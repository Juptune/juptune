/*
 * Original Preserved license:
 *  Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *  Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved
 *
 *  Licensed under the Apache License 2.0 (the "License").  You may not use
 *  this file except in compliance with the License.  You can obtain a copy
 *  in the file LICENSE in the source distribution or at
 *  https://www.openssl.org/source/license.html
 *
 * Significant Changes:
 *  The contents of this file originated from "rsa.h" from the original OpenSSH source code, however it's been hand-translated from C to D.
 */

module juptune.crypto2.openssl.binding.rsa;

import juptune.crypto2.openssl.binding.params : OSSL_PARAM;

extern(C) @nogc nothrow:

enum RSA_PKCS1_PADDING = 1;
enum RSA_NO_PADDING = 3;
enum RSA_PKCS1_OAEP_PADDING = 4;
enum RSA_X931_PADDING = 5;
enum RSA_PKCS1_PSS_PADDING = 6;
enum RSA_PKCS1_WITH_TLS_PADDING = 7;