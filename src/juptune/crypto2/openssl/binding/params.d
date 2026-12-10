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
 *  The contents of this file originated from "params.h" from the original OpenSSH source code, however it's been hand-translated from C to D.
 */

module juptune.crypto2.openssl.binding.params;

import juptune.crypto2.openssl.binding.bn : BIGNUM;

extern(C) @nogc nothrow:

struct OSSL_PARAM_BLD {}
struct OSSL_PARAM {}

OSSL_PARAM_BLD* OSSL_PARAM_BLD_new();
void OSSL_PARAM_BLD_free(OSSL_PARAM_BLD* bld);
OSSL_PARAM* OSSL_PARAM_BLD_to_param(OSSL_PARAM_BLD* bld);
int OSSL_PARAM_BLD_push_BN(OSSL_PARAM_BLD* bld, const(char)* key, const(BIGNUM)* bn);
int OSSL_PARAM_BLD_push_utf8_string(OSSL_PARAM_BLD *bld, const char *key, const char *buf, size_t bsize);
int OSSL_PARAM_BLD_push_octet_string(OSSL_PARAM_BLD *bld, const char *key, const void *buf, size_t bsize);

void OSSL_PARAM_free(OSSL_PARAM* params);

version(Juptune_OpenSSL_3)
{
    alias OSSL_PARAM_clear_free = OSSL_PARAM_free; // (Less secure, but OSSL_PARAM_clear_free doesn't exist in OpenSSL 3)
}
else
{
    void OSSL_PARAM_clear_free(OSSL_PARAM* params);
}