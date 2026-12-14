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

/**
 * @file  ssl_cxx.h
 * @brief Helpers shared by the mod_ssl sources built as C++.
 *
 * Include after ssl_private.h, from C++ only.  Needs AWS-LC or
 * BoringSSL for bssl::UniquePtr.
 */

#ifndef SSL_CXX_H
#define SSL_CXX_H

#ifndef __cplusplus
#error "ssl_cxx.h is for the C++ mod_ssl sources"
#endif

#include <openssl/x509.h>

namespace modssl {

/* Replace the connection's reference to the client certificate, which
 * the connection owns, and forget the DN computed from the old one.
 * Passing nullptr drops the reference. */
inline void set_client_cert(SSLConnRec *sslconn, bssl::UniquePtr<X509> cert)
{
    bssl::UniquePtr<X509> old(sslconn->client_cert);
    sslconn->client_cert = cert.release();
    sslconn->client_dn = nullptr;
}

} /* namespace modssl */

#endif /* SSL_CXX_H */
