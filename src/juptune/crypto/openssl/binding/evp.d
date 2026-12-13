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
 *  The contents of this file originated from "evp.h.in" from the original OpenSSH source code, however it's been hand-translated from C to D.
 */

module juptune.crypto.openssl.binding.evp;

import juptune.crypto.openssl.binding.params : OSSL_PARAM;

extern(C) @nogc nothrow:

struct EVP_PKEY_CTX {}
struct EVP_PKEY {}
struct EVP_MD {}
struct EVP_CIPHER {}
struct EVP_CIPHER_CTX {}
struct EVP_KDF {}
struct EVP_KDF_CTX {}

enum EVP_PKEY_PUBLIC_KEY = 0x04 | 0x80 | 0x02;
enum EVP_PKEY_KEYPAIR    = EVP_PKEY_PUBLIC_KEY | 0x01;

EVP_PKEY_CTX* EVP_PKEY_CTX_new(EVP_PKEY* pkey, void* e);
EVP_PKEY_CTX* EVP_PKEY_CTX_new_from_name(void* libctx, const(char)* name, const(char)* propquery);
EVP_PKEY* EVP_PKEY_new_raw_public_key_ex(void* libctx, const char* keytype, const char* propq, const(ubyte)* key, size_t keylen);
EVP_PKEY* EVP_PKEY_new_raw_private_key_ex(void* libctx, const char* keytype, const char* propq, const(ubyte)* key, size_t keylen);
void EVP_PKEY_CTX_free(EVP_PKEY_CTX* ctx);
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_fromdata(EVP_PKEY_CTX* ctx, EVP_PKEY** ppkey, int selection, OSSL_PARAM* param);
void EVP_PKEY_free(EVP_PKEY* pkey);
int EVP_PKEY_get_bits(const(EVP_PKEY)* pkey);

int EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX* ctx, int pad_mode);
int EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX* ctx, const(EVP_MD)* md);

int EVP_PKEY_encrypt_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_encrypt(EVP_PKEY_CTX* ctx, ubyte* out_, size_t* outlen, const(ubyte)* in_, size_t inlen);

int EVP_PKEY_decrypt_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_decrypt(EVP_PKEY_CTX* ctx, ubyte* out_, size_t* outlen, const(ubyte)* in_, size_t inlen);

int EVP_PKEY_verify_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_verify(EVP_PKEY_CTX* ctx, const(ubyte)* sig, size_t siglen, const(ubyte)* tbs, size_t tbslen);

int EVP_PKEY_sign_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_sign(EVP_PKEY_CTX* ctx, ubyte* sig, size_t* siglen, const(ubyte)* tbs, size_t tbslen);

int EVP_PKEY_keygen_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_keygen(EVP_PKEY_CTX* ctx, EVP_PKEY** ppkey);

int EVP_PKEY_get_raw_public_key(const EVP_PKEY* pkey, ubyte* pub, size_t* len);

int EVP_PKEY_derive_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX* ctx, EVP_PKEY* peer);
int EVP_PKEY_derive(EVP_PKEY_CTX* ctx, ubyte* key, size_t* keylen);

EVP_PKEY* EVP_EC_gen(const(char)* curve);

EVP_MD* EVP_MD_fetch(void* ctx, const(char)* algorithm, const(char)* properties);
int EVP_MD_get_size(const EVP_MD* md);
int EVP_Digest(const(ubyte)* data, size_t count, ubyte* md, ubyte* size, const EVP_MD* type, void* impl);

EVP_CIPHER* EVP_CIPHER_fetch(void* ctx, const(char)* algorithm, const(char)* properties);
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new();
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* ctx);
int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX* ctx);
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX* ctx, const(EVP_CIPHER)* type, const(ubyte)* key, const(ubyte)* iv, const(OSSL_PARAM)* params);
int EVP_EncryptUpdate(EVP_CIPHER_CTX* ctx, ubyte* out_, int* outl, const(ubyte)* in_, int inl);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX* ctx, ubyte* out_, int* outl);
int EVP_DecryptInit_ex2(EVP_CIPHER_CTX* ctx, const(EVP_CIPHER)* type, const(ubyte)* key, const(ubyte)*iv, const(OSSL_PARAM)* params);
int EVP_DecryptUpdate(EVP_CIPHER_CTX* ctx, ubyte* out_, int* outl, const(ubyte)* in_, int inl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX* ctx, ubyte* outm, int* outl);
int EVP_CIPHER_get_block_size(const(EVP_CIPHER)* e);
int EVP_CIPHER_get_key_length(const(EVP_CIPHER)* e);
int EVP_CIPHER_get_iv_length(const(EVP_CIPHER)* e);
int EVP_CIPHER_CTX_get_tag_length(const(EVP_CIPHER_CTX)* ctx);
int EVP_CIPHER_CTX_set_padding(const(EVP_CIPHER_CTX)* ctx, int padding);
int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX* ctx, int cmd, int p1, void* p2);

enum EVP_CTRL_AEAD_GET_TAG = 0x10;
enum EVP_CTRL_AEAD_SET_TAG = 0x11;

EVP_KDF_CTX* EVP_KDF_CTX_new(EVP_KDF* kdf);
void EVP_KDF_CTX_free(EVP_KDF_CTX *ctx);
void EVP_KDF_CTX_reset(EVP_KDF_CTX *ctx);
size_t EVP_KDF_CTX_get_kdf_size(EVP_KDF_CTX *ctx);
int EVP_KDF_derive(EVP_KDF_CTX* ctx, ubyte* key, size_t keylen, const(OSSL_PARAM)* params);
EVP_KDF* EVP_KDF_fetch(void* libctx, const(char)* algorithm, const(char)* properties);
int EVP_KDF_CTX_set_params(EVP_KDF_CTX* ctx, const(OSSL_PARAM)* params);