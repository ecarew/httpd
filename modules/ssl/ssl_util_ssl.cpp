/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*                      _             _
 *  _ __ ___   ___   __| |    ___ ___| |  mod_ssl
 * | '_ ` _ \ / _ \ / _` |   / __/ __| |  Apache Interface to OpenSSL
 * | | | | | | (_) | (_| |   \__ \__ \ |
 * |_| |_| |_|\___/ \__,_|___|___/___/_|
 *                      |_____|
 *  ssl_util_ssl.cpp
 *  Additional Utility Functions for OpenSSL
 *
 *  C++ trial (benchmark phase 6): object lifetimes are held by
 *  bssl::UniquePtr instead of explicit *_free calls and cleanup gotos.
 *  bssl::UniquePtr exists only in AWS-LC and BoringSSL, so this file
 *  needs one of them.  Every exported function keeps C linkage and its
 *  C signature; ownership crosses the C boundary with release().
 */

/* The C++ standard and TLS library headers come first, outside the
 * extern "C" block below: they contain templates, which cannot have C
 * linkage.  Their include guards make the later includes from
 * ssl_private.h no-ops. */
#include <memory>
#include <type_traits>
#include <utility>

#include <openssl/base.h>

#if !defined(OPENSSL_IS_AWSLC) && !defined(OPENSSL_IS_BORINGSSL)
#error "ssl_util_ssl.cpp needs bssl::UniquePtr (AWS-LC or BoringSSL)"
#endif

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

extern "C" {
#include "ssl_private.h"
}

/*  _________________________________________________________________
**
**  Additional High-Level Functions for OpenSSL
**  _________________________________________________________________
*/

namespace {

/* we initialize this index at startup time
 * and never write to it at request time,
 * so this static is thread safe.
 * also note that OpenSSL increments at static variable when
 * SSL_get_ex_new_index() is called, so we _must_ do this at startup.
 */
int app_data2_idx = -1;

} // namespace

void modssl_init_app_data2_idx(void)
{
    if (app_data2_idx > -1) {
        return;
    }

    /* we _do_ need to call this twice */
    for (int i = 0; i <= 1; i++) {
        app_data2_idx =
            SSL_get_ex_new_index(0,
                                 const_cast<char *>("Second Application Data for SSL"),
                                 nullptr, nullptr, nullptr);
    }
}

void *modssl_get_app_data2(SSL *ssl)
{
    return SSL_get_ex_data(ssl, app_data2_idx);
}

static void modssl_set_app_data2(SSL *ssl, void *arg)
{
    SSL_set_ex_data(ssl, app_data2_idx, arg);
}

void modssl_set_request_app_data(SSL *ssl, request_rec *r)
{
    /* Link the SSL * to the request (or unlink it, with r NULL) for
     * ssl_callback_SSLVerify().  The caller only links it while the
     * request's access checks run, on the connection which owns the SSL *,
     * so the link never outlives the request. */
    modssl_set_app_data2(ssl, r);
}

/*  _________________________________________________________________
**
**  High-Level Private Key Loading
**  _________________________________________________________________
*/

EVP_PKEY *modssl_read_privatekey(const char *filename, pem_password_cb *cb, void *s)
{
    /* 1. try PEM (= DER+Base64+headers) */
    {
        bssl::UniquePtr<BIO> file(BIO_new_file(filename, "r"));
        if (!file)
            return nullptr;
        if (EVP_PKEY *rc = PEM_read_bio_PrivateKey(file.get(), nullptr, cb, s))
            return rc;
    }

    /* 2. try DER+Base64 */
    {
        bssl::UniquePtr<BIO> file(BIO_new_file(filename, "r"));
        if (!file)
            return nullptr;
        bssl::UniquePtr<BIO> chain(BIO_new(BIO_f_base64()));
        if (!chain)
            return nullptr;
        /* The chain now owns the file BIO; in AWS-LC and BoringSSL,
         * BIO_free (the UniquePtr deleter) frees the whole chain. */
        BIO_push(chain.get(), file.release());
        if (EVP_PKEY *rc = d2i_PrivateKey_bio(chain.get(), nullptr))
            return rc;
    }

    /* 3. try plain DER */
    bssl::UniquePtr<BIO> file(BIO_new_file(filename, "r"));
    if (!file)
        return nullptr;
    return d2i_PrivateKey_bio(file.get(), nullptr);
}

/*  _________________________________________________________________
**
**  Smart shutdown
**  _________________________________________________________________
*/

int modssl_smart_shutdown(SSL *ssl)
{
    /*
     * Repeat the calls, because SSL_shutdown internally dispatches through a
     * little state machine. Usually only one or two iterations should be
     * needed, so we restrict the total number of restrictions in order to
     * avoid process hangs in case the client played bad with the socket
     * connection and OpenSSL cannot recognize it.
     */
    int rc = 0;
    bool flush = !(SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN);
    for (int i = 0; i < 4 /* max 2x pending + 2x data = 4 */; i++) {
        rc = SSL_shutdown(ssl);
        if (rc >= 0 && flush && (SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN)) {
            /* Once the close notify is sent through the output filters,
             * ensure it is flushed through the socket.
             */
            if (BIO_flush(SSL_get_wbio(ssl)) <= 0) {
                rc = -1;
                break;
            }
            flush = false;
        }
        if (rc != 0)
            break;
    }
    return rc;
}

/*  _________________________________________________________________
**
**  Certificate Checks
**  _________________________________________________________________
*/

/* retrieve basic constraints ingredients */
BOOL modssl_X509_getBC(X509 *cert, int *ca, int *pathlen)
{
    bssl::UniquePtr<BASIC_CONSTRAINTS> bc(static_cast<BASIC_CONSTRAINTS *>(
        X509_get_ext_d2i(cert, NID_basic_constraints, nullptr, nullptr)));
    if (!bc)
        return FALSE;
    *ca = bc->ca;
    *pathlen = -1 /* unlimited */;
    if (bc->pathlen != nullptr) {
        bssl::UniquePtr<BIGNUM> bn(ASN1_INTEGER_to_BN(bc->pathlen, nullptr));
        if (!bn)
            return FALSE;
        bssl::UniquePtr<char> cp(BN_bn2dec(bn.get()));
        if (!cp)
            return FALSE;
        *pathlen = atoi(cp.get());
    }
    return TRUE;
}

/* Takes ownership of bio, as the C version did. */
char *modssl_bio_free_read(apr_pool_t *p, BIO *bio)
{
    bssl::UniquePtr<BIO> owned(bio);
    int len = BIO_pending(owned.get());
    char *result = nullptr;

    if (len > 0) {
        result = static_cast<char *>(apr_palloc(p, len + 1));
        len = BIO_read(owned.get(), result, len);
        result[len] = NUL;
    }
    return result;
}

/* Convert ASN.1 string to a pool-allocated char * string, escaping
 * control characters.  If raw is zero, convert to UTF-8, otherwise
 * unchanged from the character set. */
char *modssl_ASN1_STRING_convert(apr_pool_t *p, const ASN1_STRING *asn1str, int raw)
{
    bssl::UniquePtr<BIO> bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return nullptr;

    unsigned long flags = ASN1_STRFLGS_ESC_CTRL;
    if (!raw) flags |= ASN1_STRFLGS_UTF8_CONVERT;

    ASN1_STRING_print_ex(bio.get(), asn1str, flags);

    return modssl_bio_free_read(p, bio.release());
}

namespace {

char *asn1_string_to_utf8(apr_pool_t *p, const ASN1_STRING *a)
{
    return modssl_ASN1_STRING_convert(p, a, 0);
}

} // namespace

/* convert a NAME_ENTRY to UTF8 string */
char *modssl_X509_NAME_ENTRY_to_string(apr_pool_t *p, const X509_NAME_ENTRY *xsne,
                                       int raw)
{
    char *result = modssl_ASN1_STRING_convert(p, X509_NAME_ENTRY_get_data(xsne), raw);
    ap_xlate_proto_from_ascii(result, len);
    return result;
}

/*
 * convert an X509_NAME to an RFC 2253 formatted string, optionally truncated
 * to maxlen characters (specify a maxlen of 0 for no length limit)
 */
char *modssl_X509_NAME_to_string(apr_pool_t *p, const X509_NAME *dn, int maxlen)
{
    bssl::UniquePtr<BIO> bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return nullptr;

    char *result = nullptr;
    X509_NAME_print_ex(bio.get(), dn, 0, XN_FLAG_RFC2253);
    int len = BIO_pending(bio.get());
    if (len > 0) {
        result = static_cast<char *>(
            apr_palloc(p, (maxlen > 0) ? maxlen + 1 : len + 1));
        if (maxlen > 0 && maxlen < len) {
            len = BIO_read(bio.get(), result, maxlen);
            if (maxlen > 2) {
                /* insert trailing ellipsis if there's enough space */
                apr_snprintf(result + maxlen - 3, 4, "...");
            }
        } else {
            len = BIO_read(bio.get(), result, len);
        }
        result[len] = NUL;
    }
    return result;
}

namespace {

void parse_otherName_value(apr_pool_t *p, const ASN1_TYPE *value,
                           const char *onf, apr_array_header_t **entries)
{
    const char *str;
    const int nid = onf ? OBJ_txt2nid(onf) : NID_undef;

    if (!value || (nid == NID_undef) || !*entries)
       return;

    /*
     * Currently supported otherName forms (values for "onf"):
     * "msUPN" (1.3.6.1.4.1.311.20.2.3): Microsoft User Principal Name
     * "id-on-dnsSRV" (1.3.6.1.5.5.7.8.7): SRVName, as specified in RFC 4985
     */
    if ((nid == NID_ms_upn) && (value->type == V_ASN1_UTF8STRING) &&
        (str = asn1_string_to_utf8(p, value->value.utf8string))) {
        APR_ARRAY_PUSH(*entries, const char *) = str;
    } else if (strEQ(onf, "id-on-dnsSRV") &&
               (value->type == V_ASN1_IA5STRING) &&
               (str = asn1_string_to_utf8(p, value->value.ia5string))) {
        APR_ARRAY_PUSH(*entries, const char *) = str;
    }
}

} // namespace

/*
 * Return an array of subjectAltName entries of type "type". If idx is -1,
 * return all entries of the given type, otherwise return an array consisting
 * of the n-th occurrence of that type only. Currently supported types:
 * GEN_EMAIL (rfc822Name)
 * GEN_DNS (dNSName)
 * GEN_OTHERNAME (requires the otherName form ["onf"] argument to be supplied,
 *                see parse_otherName_value for the currently supported forms)
 */
BOOL modssl_X509_getSAN(apr_pool_t *p, X509 *x509, int type, const char *onf,
                        int idx, apr_array_header_t **entries)
{
    const int nid = onf ? OBJ_txt2nid(onf) : NID_undef;

    if (!x509 || (type < GEN_OTHERNAME) ||
        ((type == GEN_OTHERNAME) && (nid == NID_undef)) ||
        (type > GEN_RID) || (idx < -1) ||
        !(*entries = apr_array_make(p, 0, sizeof(char *)))) {
        *entries = nullptr;
        return FALSE;
    }

    /* The deleter frees the stack and every GENERAL_NAME in it
     * (sk_GENERAL_NAME_pop_free in the C version). */
    bssl::UniquePtr<STACK_OF(GENERAL_NAME)> names(
        static_cast<STACK_OF(GENERAL_NAME) *>(
            X509_get_ext_d2i(x509, NID_subject_alt_name, nullptr, nullptr)));
    if (names) {
        int n = 0;
        const char *utf8str;

        for (size_t i = 0; i < sk_GENERAL_NAME_num(names.get()); i++) {
            const GENERAL_NAME *name = sk_GENERAL_NAME_value(names.get(), i);

            if (name->type != type)
                continue;

            switch (type) {
            case GEN_EMAIL:
            case GEN_DNS:
                if (((idx == -1) || (n == idx)) &&
                    (utf8str = asn1_string_to_utf8(p, name->d.ia5))) {
                    APR_ARRAY_PUSH(*entries, const char *) = utf8str;
                }
                n++;
                break;
            case GEN_OTHERNAME:
                if (OBJ_obj2nid(name->d.otherName->type_id) == nid) {
                    if (((idx == -1) || (n == idx))) {
                        parse_otherName_value(p, name->d.otherName->value,
                                              onf, entries);
                    }
                    n++;
                }
                break;
            default:
                /*
                 * Not implemented right now:
                 * GEN_X400 (x400Address)
                 * GEN_DIRNAME (directoryName)
                 * GEN_EDIPARTY (ediPartyName)
                 * GEN_URI (uniformResourceIdentifier)
                 * GEN_IPADD (iPAddress)
                 * GEN_RID (registeredID)
                 */
                break;
            }

            if ((idx != -1) && (n > idx))
               break;
        }
    }

    return apr_is_empty_array(*entries) ? FALSE : TRUE;
}

namespace {

/* return an array of (RFC 6125 coined) DNS-IDs and CN-IDs in a certificate */
BOOL getIDs(apr_pool_t *p, X509 *x509, apr_array_header_t **ids)
{
    /* First, the DNS-IDs (dNSName entries in the subjectAltName extension) */
    if (!x509 ||
        (modssl_X509_getSAN(p, x509, GEN_DNS, nullptr, -1, ids) == FALSE && !*ids)) {
        *ids = nullptr;
        return FALSE;
    }

    /* Second, the CN-IDs (commonName attributes in the subject DN) */
    MODSSL_X509_NAME_CONST X509_NAME *subj = X509_get_subject_name(x509);
    int i = -1;
    while ((i = X509_NAME_get_index_by_NID(subj, NID_commonName, i)) != -1) {
        APR_ARRAY_PUSH(*ids, const char *) =
            modssl_X509_NAME_ENTRY_to_string(p, X509_NAME_get_entry(subj, i), 0);
    }

    return apr_is_empty_array(*ids) ? FALSE : TRUE;
}

} // namespace

/*
 * Check if a certificate matches for a particular name, by iterating over its
 * DNS-IDs and CN-IDs (RFC 6125), optionally with basic wildcard matching.
 * If server_rec is non-NULL, some (debug/trace) logging is enabled.
 */
BOOL modssl_X509_match_name(apr_pool_t *p, X509 *x509, const char *name,
                            BOOL allow_wildcard, server_rec *s)
{
    BOOL matched = FALSE;
    apr_array_header_t *ids;

    /*
     * At some day in the future, this might be replaced with X509_check_host()
     * (available in OpenSSL 1.0.2 and later), but two points should be noted:
     * 1) wildcard matching in X509_check_host() might yield different
     *    results (by default, it supports a broader set of patterns, e.g.
     *    wildcards in non-initial positions);
     * 2) we lose the option of logging each DNS- and CN-ID (until a match
     *    is found).
     */

    if (getIDs(p, x509, &ids)) {
        const char *cp;
        char **id = reinterpret_cast<char **>(ids->elts);

        for (int i = 0; i < ids->nelts; i++) {
            if (!id[i])
                continue;

            /*
             * Determine if it is a wildcard ID - we're restrictive
             * in the sense that we require the wildcard character to be
             * THE left-most label (i.e., the ID must start with "*.")
             */
            const BOOL is_wildcard =
                (*id[i] == '*' && *(id[i]+1) == '.') ? TRUE : FALSE;

            /*
             * If the ID includes a wildcard character (and the caller is
             * allowing wildcards), check if it matches for the left-most
             * DNS label - i.e., the wildcard character is not allowed
             * to match a dot. Otherwise, try a simple string compare.
             */
            if ((allow_wildcard == TRUE && is_wildcard == TRUE &&
                 (cp = ap_strchr_c(name, '.')) && !strcasecmp(id[i]+1, cp)) ||
                !strcasecmp(id[i], name)) {
                matched = TRUE;
            }

            if (s) {
                ap_log_error(APLOG_MARK, APLOG_TRACE3, 0, s,
                             "[%s] modssl_X509_match_name: expecting name '%s', "
                             "%smatched by ID '%s'",
                             (mySrvConfig(s))->vhost_id, name,
                             matched == TRUE ? "" : "NOT ", id[i]);
            }

            if (matched == TRUE) {
                break;
            }
        }

    }

    if (s) {
        ssl_log_xerror(SSLLOG_MARK, APLOG_DEBUG, 0, p, s, x509,
                       APLOGNO(02412) "[%s] Cert %s for name '%s'",
                       (mySrvConfig(s))->vhost_id,
                       matched == TRUE ? "matches" : "does not match",
                       name);
    }

    return matched;
}

/*  _________________________________________________________________
**
**  Custom (EC)DH parameter support
**  _________________________________________________________________
*/

/* AWS-LC and BoringSSL report OPENSSL_VERSION_NUMBER 1.1.1, so only the
 * pre-3.0 branches of the C version apply here. */
DH *modssl_dh_from_file(const char *file)
{
    bssl::UniquePtr<BIO> bio(BIO_new_file(file, "r"));
    if (!bio)
        return nullptr;
    return PEM_read_bio_DHparams(bio.get(), nullptr, nullptr, nullptr);
}

#ifdef HAVE_ECC
EC_GROUP *modssl_ec_group_from_file(const char *file)
{
    bssl::UniquePtr<BIO> bio(BIO_new_file(file, "r"));
    if (!bio)
        return nullptr;
    return PEM_read_bio_ECPKParameters(bio.get(), nullptr, nullptr, nullptr);
}
#endif

/*  _________________________________________________________________
**
**  Session Stuff
**  _________________________________________________________________
*/

char *modssl_SSL_SESSION_id2sz(IDCONST unsigned char *id, int idlen,
                               char *str, int strsize)
{
    if (idlen > SSL_MAX_SSL_SESSION_ID_LENGTH)
        idlen = SSL_MAX_SSL_SESSION_ID_LENGTH;

    /* We must ensure not to process more than what would fit in the
     * destination buffer, including terminating NULL */
    if (idlen > (strsize-1) / 2)
        idlen = (strsize-1) / 2;

    ap_bin2hex(id, idlen, str);

    return str;
}

/*  _________________________________________________________________
**
**  Certificate/Key Stuff
**  _________________________________________________________________
*/

apr_status_t modssl_read_cert(apr_pool_t *p,
                              const char *cert_pem, const char *key_pem,
                              pem_password_cb *cb, void *ud,
                              X509 **pcert, EVP_PKEY **pkey)
{
    *pcert = nullptr;
    *pkey = nullptr;

    bssl::UniquePtr<BIO> in(BIO_new_mem_buf(cert_pem, -1));
    if (!in)
        return APR_ENOMEM;
    bssl::UniquePtr<X509> x(PEM_read_bio_X509(in.get(), nullptr, cb, ud));
    if (!x)
        return APR_ENOENT;

    in.reset(BIO_new_mem_buf(key_pem ? key_pem : cert_pem, -1));
    if (!in)
        return APR_ENOMEM;
    bssl::UniquePtr<EVP_PKEY> key(PEM_read_bio_PrivateKey(in.get(), nullptr, cb, ud));
    if (!key)
        return APR_ENOENT;

    /* Success: ownership passes to the caller. */
    *pcert = x.release();
    *pkey = key.release();
    return APR_SUCCESS;
}

apr_status_t modssl_cert_get_pem(apr_pool_t *p,
                                 X509 *cert1, X509 *cert2,
                                 const char **ppem)
{
    *ppem = nullptr;

    bssl::UniquePtr<BIO> bio(BIO_new(BIO_s_mem()));
    if (!bio
        || PEM_write_bio_X509(bio.get(), cert1) != 1
        || (cert2 && PEM_write_bio_X509(bio.get(), cert2) != 1))
        return APR_ENOMEM;

    *ppem = modssl_bio_free_read(p, bio.release());
    return APR_SUCCESS;
}

void modssl_set_reneg_state(SSLConnRec *sslconn, modssl_reneg_state state)
{
#ifdef SSL_OP_NO_RENEGOTIATION
    switch (state) {
    case RENEG_ALLOW:
        SSL_clear_options(sslconn->ssl, SSL_OP_NO_RENEGOTIATION);
        break;
    default:
        SSL_set_options(sslconn->ssl, SSL_OP_NO_RENEGOTIATION);
        break;
    }
#else
    sslconn->reneg_state = state;
#endif
}
