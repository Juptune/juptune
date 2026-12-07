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
 *  The contents of this file originated from "err.h.in" from the original OpenSSH source code, however it's been hand-translated from C to D.
 */

module juptune.crypto2.openssl.binding.err;

import juptune.crypto2.openssl.binding.params : OSSL_PARAM;

extern(C) @nogc nothrow:

ulong ERR_get_error();
void ERR_error_string_n(ulong e, char* buf, size_t len);