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
 *  The contents of this file originated from "rand.h" from the original OpenSSH source code, however it's been hand-translated from C to D.
 */

module juptune.crypto2.openssl.binding.rand;

extern(C) @nogc nothrow:

int RAND_bytes(ubyte* buf, int num);
int RAND_priv_bytes(ubyte* buf, int num);