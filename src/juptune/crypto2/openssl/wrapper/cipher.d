/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.cipher;

import juptune.core.util                       : Result;
import juptune.crypto2.openssl.wrapper.helpers : opensslErrorToResult;

/++
 + A wrapper around an OpenSSL cipher (EVP_CIPHER).
 +
 + Notes:
 +  This is not a RAII struct - the underlying EVP_CIPHER* will live for the entire lifetime
 +  of the program (and is thread safe), so it's safe to pass this around freely.
 +
 +  Please use `OpenSslCipher.g_byAlgorithm` to fetch existing instances of this type.
 + ++/
shared struct OpenSslCipher
{
    import juptune.crypto2.openssl.binding : EVP_CIPHER, EVP_CIPHER_get_key_length, EVP_CIPHER_get_iv_length;

    enum Algorithm
    {
        FAILSAFE,
        chacha20_poly1305, // IETF version; treated as a GCM cipher for the purposes of the "AEAD Interface" section in OpenSSL's shitty docs
    }

    // (These are set by the module ctor)

    /// A map of all available ciphers, by their D enum.
    __gshared OpenSslCipher[Algorithm] g_byAlgorithm;

    private
    {
        EVP_CIPHER* _handle;
        Algorithm   _algorithm;
        string      _opensslIdentifier;

        invariant(this._handle !is null, "bug: attempted to use an uninitialised cipher");
    }

    package(juptune.crypto2) EVP_CIPHER* handle() @trusted @nogc nothrow const => cast(EVP_CIPHER*)this._handle; // (remove implicit shared)

    /// Returns: The identifier used by OpenSSL to refer to this cipher.
    string identifier() @safe @nogc nothrow const => this._opensslIdentifier;

    /// Returns: The amount of bytes the key is expected to be.
    uint keyLengthInBytes() @trusted @nogc nothrow const => EVP_CIPHER_get_key_length(this.handle);

    /// Returns: The amount of bytes the IV is expected to be.
    uint ivLengthInBytes() @trusted @nogc nothrow const => EVP_CIPHER_get_iv_length(this.handle);
}

// We only need to fetch the EVP_CIPHER for each algorithm a single time, so we'll do it on startup
shared static this()
{
    import juptune.crypto2.openssl.binding : EVP_CIPHER_fetch;

    OpenSslCipher[OpenSslCipher.Algorithm] byAlgorithm;

    void load(OpenSslCipher.Algorithm alg, string name)
    {
        auto md = cast(shared)EVP_CIPHER_fetch(null, name.ptr, null);
        assert(md !is null, "Fetch failed for: "~name);
        byAlgorithm[alg] = OpenSslCipher(md, alg, name);
    }

    with(OpenSslCipher.Algorithm)
    {
        load(chacha20_poly1305, "ChaCha20-Poly1305");
    }

    OpenSslCipher.g_byAlgorithm = byAlgorithm;
}

/++
 + A high-level wrapper around `EVP_CIPHER_CTX` which provides the ability to both encrypt and decrypt
 + using a given `OpenSslCipher`.
 +
 + It's recommended to use the aliases to this type instead of using the template params.
 +
 + Notes:
 +  This is a RAII struct where the underlying contexts are automatically released upon this type's dtor running.
 +
 +  This type intentionally uses separate contexts for encryption and decryption, but otherwise attempts to reuse them.
 +
 +  Unlike `OpenSslCipher`, this type isn't intended to be thread-safe.
 + ++/
struct OpenSslCipherInstance(string CipherType)
{
    import juptune.crypto2.openssl.binding : EVP_CIPHER_CTX;

    private
    {
        EVP_CIPHER_CTX* _encryptCtx;
        EVP_CIPHER_CTX* _decryptCtx;
        OpenSslCipher   _cipher;

        // invariant(this._encryptCtx !is null && this._decryptCtx !is null, "bug: attempted to use an uninitialised cipher instance"); // @suppress(dscanner.style.long_line)
    }

    @disable this(this);

    ~this() @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : EVP_CIPHER_CTX_free;

        if(this._encryptCtx is null && this._decryptCtx is null)
            return;

        EVP_CIPHER_CTX_free(this._encryptCtx);
        EVP_CIPHER_CTX_free(this._decryptCtx);
        this._encryptCtx = null;
        this._decryptCtx = null;
    }

    /++
     + Creates an instance of a given `OpenSslCipher`.
     +
     + Params:
     +  cipher = The cipher to create an instance of.
     +  output = The outputted instance.
     +
     + Throws:
     +  `OpenSslError.error` if the OpenSSL API returns an error.
     + ++/
    static Result fromCipher(OpenSslCipher cipher, scope out OpenSslCipherInstance output) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : EVP_CIPHER_CTX_new;
        import juptune.crypto2.openssl.wrapper : OpenSslError;

        output._encryptCtx = EVP_CIPHER_CTX_new();
        output._decryptCtx = EVP_CIPHER_CTX_new();
        output._cipher     = cipher;

        if(output._encryptCtx is null)
            return Result.make(OpenSslError.error, "failed to allocate cipher encryption context");
        if(output._decryptCtx is null)
            return Result.make(OpenSslError.error, "failed to allocate cipher decryption context");

        return Result.noError;
    }

    static if(CipherType == "AEAD")
    {
        /++
         + Encrypts data in place using the given key and IV, and produces an AEAD authentication tag.
         +
         + Notes:
         +  The length of `inoutToEncrypt` MUST be a multiple of the cipher's block size. CHACHA20_POLY1305 for example has
         +  a block size of 1, so any length is fine.
         +
         +  Similarly `outAeadTag` MUST be the exact length of the cipher's resulting authentication tag, which is usually 16 bytes.
         +
         +  The value of `inoutToEncrypt` and `outAeadTag` is undefined if an error is thrown.
         +
         + Params:
         +  key             = The private encryption key.
         +  iv              = The potentially public IV.
         +  inoutToEncrypt  = The plaintext data to encrypt. All of the data in this array will be overwritten with its equivalent ciphertext.
         +  outAeadTag      = A buffer to output the AEAD authentication tag into.
         +
         + Throws:
         +  `OpenSslError.error` if the OpenSSL API returns an error.
         + ++/
        Result encryptInPlace(
            scope const(ubyte)[] key,
            scope const(ubyte)[] iv,
            scope const(ubyte)[] additionalData,
            scope ubyte[]        inoutToEncrypt,
            scope ubyte[]        outAeadTag,
        ) @trusted @nogc nothrow
        in(key.length == this._cipher.keyLengthInBytes, "bug: key is not the EXACT right size for the underlying cipher") // @suppress(dscanner.style.long_line)
        in(iv.length == this._cipher.ivLengthInBytes, "bug: iv is not the EXACT right size for the underlying cipher") // @suppress(dscanner.style.long_line)
        in(inoutToEncrypt.length > 0, "bug: inoutToEncrypt is empty")
        in(inoutToEncrypt.length <= int.max, "bug: inoutToEncrypt can only be at most int.max in size")
        {
            import juptune.crypto2.openssl.binding : 
                EVP_CIPHER_CTX_get_tag_length,
                EVP_CIPHER_CTX_set_padding,
                EVP_CIPHER_CTX_reset,
                EVP_CIPHER_CTX_ctrl,
                EVP_CTRL_AEAD_GET_TAG,
                EVP_EncryptInit_ex2,
                EVP_EncryptUpdate,
                EVP_EncryptFinal_ex
            ;

            auto ret = EVP_CIPHER_CTX_reset(this._encryptCtx);
            if(ret != 1)
                return opensslErrorToResult("when resetting cipher encryption context");

            ret = EVP_EncryptInit_ex2(this._encryptCtx, this._cipher.handle, key.ptr, iv.ptr, null);
            if(ret != 1)
                return opensslErrorToResult("when initialising cipher encryption context");

            ret = EVP_CIPHER_CTX_set_padding(this._encryptCtx, 0); // Disable padding, since we expect inoutToEncrypt to be the correct size already
            if(ret != 1)
                return opensslErrorToResult("when disabling padding for cipher encryption context");

            int outl;

            if(additionalData.length > 0)
            {
                ret = EVP_EncryptUpdate(
                    this._encryptCtx,
                    out_: null,
                    outl: &outl,
                    in_: additionalData.ptr,
                    inl: cast(int)additionalData.length,
                );
                if(ret != 1)
                    return opensslErrorToResult("when setting up aad using a cipher encryption context");
                assert(outl == additionalData.length);
            }

            ret = EVP_EncryptUpdate(
                this._encryptCtx,
                out_: inoutToEncrypt.ptr,
                outl: &outl,
                in_: inoutToEncrypt.ptr,
                inl: cast(int)inoutToEncrypt.length,
            );
            if(ret != 1)
                return opensslErrorToResult("when encrypting using a cipher encryption context");
            assert(outl == inoutToEncrypt.length);

            ret = EVP_EncryptFinal_ex(this._encryptCtx, inoutToEncrypt.ptr + outl, &outl);
            if(ret != 1)
                return opensslErrorToResult("when finishing encryption for cipher encryption context");
            assert(outl == 0);

            ret = EVP_CIPHER_CTX_ctrl(this._encryptCtx, EVP_CTRL_AEAD_GET_TAG, cast(int)outAeadTag.length, outAeadTag.ptr); // @suppress(dscanner.style.long_line)
            if(ret != 1)
                return opensslErrorToResult("when fetching AEAD tag from cipher encryption context");

            return Result.noError;
        }

        /++
         + Decrypts data in place using the given key and IV, and validates using an AEAD authentication tag.
         +
         + Notes:
         +  The length of `inoutToDecrypt` MUST be a multiple of the cipher's block size. CHACHA20_POLY1305 for example has
         +  a block size of 1, so any length is fine.
         +
         +  Similarly `inAeadTag` MUST be the exact length of the cipher's resulting authentication tag, which is usually 16 bytes.
         +
         +  The value of `inoutToDecrypt` and `inAeadTag` is undefined if an error is thrown.
         +
         + Params:
         +  key             = The private encryption key.
         +  iv              = The potentially public IV.
         +  inoutToDecrypt  = The ciphertext data to decrypt. All of the data in this array will be overwritten with its equivalent plaintext.
         +  inAeadTag       = The AEAD tag to use for verification.
         +
         + Throws:
         +  `OpenSslError.error` if the OpenSSL API returns an error.
         + ++/
        Result decryptInPlace(
            scope const(ubyte)[] key,
            scope const(ubyte)[] iv,
            scope const(ubyte)[] additionalData,
            scope ubyte[]        inoutToDecrypt,
            scope ubyte[]        inAeadTag,
        ) @trusted @nogc nothrow
        in(key.length == this._cipher.keyLengthInBytes, "bug: key is not the EXACT right size for the underlying cipher") // @suppress(dscanner.style.long_line)
        in(iv.length == this._cipher.ivLengthInBytes, "bug: iv is not the EXACT right size for the underlying cipher") // @suppress(dscanner.style.long_line)
        in(inoutToDecrypt.length > 0, "bug: inoutToDecrypt is empty")
        in(inoutToDecrypt.length <= int.max, "bug: inoutToDecrypt can only be at most int.max in size")
        {
            import juptune.crypto2.openssl.binding : 
                EVP_CIPHER_CTX_get_tag_length,
                EVP_CIPHER_CTX_set_padding,
                EVP_CIPHER_CTX_reset,
                EVP_CIPHER_CTX_ctrl,
                EVP_CTRL_AEAD_SET_TAG,
                EVP_DecryptInit_ex2,
                EVP_DecryptUpdate,
                EVP_DecryptFinal_ex
            ;

            auto ret = EVP_CIPHER_CTX_reset(this._decryptCtx);
            if(ret != 1)
                return opensslErrorToResult("when resetting cipher decryption context");

            ret = EVP_DecryptInit_ex2(this._decryptCtx, this._cipher.handle, key.ptr, iv.ptr, null);
            if(ret != 1)
                return opensslErrorToResult("when initialising cipher decryption context");

            ret = EVP_CIPHER_CTX_ctrl(this._decryptCtx, EVP_CTRL_AEAD_SET_TAG, cast(int)inAeadTag.length, inAeadTag.ptr); // @suppress(dscanner.style.long_line)
            if(ret != 1)
                return opensslErrorToResult("when setting AEAD tag for cipher decryption context");

            ret = EVP_CIPHER_CTX_set_padding(this._decryptCtx, 0); // Disable padding, since we expect inoutToDecrypt to be the correct size already
            if(ret != 1)
                return opensslErrorToResult("when disabling padding for cipher decryption context");

            int outl;

            if(additionalData.length > 0)
            {
                ret = EVP_DecryptUpdate(
                    this._decryptCtx,
                    out_: null,
                    outl: &outl,
                    in_: additionalData.ptr,
                    inl: cast(int)additionalData.length,
                );
                if(ret != 1)
                    return opensslErrorToResult("when setting up aad using a cipher decryption context");
                assert(outl == additionalData.length, "bug: outl != additionalData.length");
            }

            ret = EVP_DecryptUpdate(
                this._decryptCtx,
                out_: inoutToDecrypt.ptr,
                outl: &outl,
                in_: inoutToDecrypt.ptr,
                inl: cast(int)inoutToDecrypt.length,
            );
            if(ret != 1)
                return opensslErrorToResult("when encrypting using a cipher decryption context");
            assert(outl == inoutToDecrypt.length, "bug: outl != inoutToDecrypt.length");

            ret = EVP_DecryptFinal_ex(this._decryptCtx, inoutToDecrypt.ptr + outl, &outl);
            if(ret != 1)
                return opensslErrorToResult("when finishing decryption for cipher decryption context");
            assert(outl == 0, "bug: outl should've been 0 - DecryptFinal has written extra data (and into a bad place)"); // @suppress(dscanner.style.long_line)

            return Result.noError;
        }
    }
    else static assert(false, "invalid CipherType: "~CipherType);
}

/++
 + An `OpenSslCipherInstance` configured to support AEAD-specific functions.
 +
 + Namely:
 +  `encryptInPlace` takes an extra parameter for outputting the authentication tag.
 + ++/
alias OpenSslCipherInstanceAead = OpenSslCipherInstance!"AEAD";