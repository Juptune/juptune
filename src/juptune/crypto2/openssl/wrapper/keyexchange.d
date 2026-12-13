/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.keyexchange;

import juptune.core.util                       : Result;
import juptune.crypto2.openssl.wrapper.helpers : opensslErrorToResult;

struct OpenSslKeyExchange
{
    import juptune.core.ds                 : Array;
    import juptune.crypto2.openssl.binding : EVP_PKEY;

    enum MAX_CLIENT_SHARE_SIZE_FOR_STACK = 32;
    enum MAX_SHARED_SECRET_SIZE          = 64;

    enum Algorithm : string
    {
        FAILSAFE        = "____",
        x25519          = "X25519",
        x25519MlKem768  = "X25519MLKEM768",
    }

    private
    {
        Algorithm _algorithm;
        EVP_PKEY* _ourPrivateKey;
        EVP_PKEY* _theirPublicKey;
        bool      _weAreTheClient;

        // To simplify the caller code, and to avoid _heavy_ by-value structs, we'll
        // transparently select between using a stack buffer or a heap buffer for storing the client share.
        ubyte[MAX_CLIENT_SHARE_SIZE_FOR_STACK] _clientShareStackBuffer;
        Array!ubyte                            _clientShareHeapBuffer;
        ubyte[]                                _clientShareSelectedBuffer;
    }

    @disable this(this);

    ~this() @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : EVP_PKEY_free;

        if(this._ourPrivateKey !is null)
        {
            EVP_PKEY_free(this._ourPrivateKey);
            this._ourPrivateKey = null;
        }
        if(this._theirPublicKey !is null)
        {
            EVP_PKEY_free(this._theirPublicKey);
            this._theirPublicKey = null;
        }

        if(this._clientShareSelectedBuffer.length > 0)
        {
            this._clientShareSelectedBuffer[] = 0; // NOTE: Assumes that the Array dtor doesn't magically run before this dtor... otherrrrrrwise RIP
            this._clientShareSelectedBuffer   = null;
        }
    }

    static Result startWithNewPrivateKeyAsClient(
        Algorithm              algorithm,
        out OpenSslKeyExchange output,
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding :
            EVP_PKEY_CTX_new_from_name,
            EVP_PKEY_CTX_free,
            EVP_PKEY_keygen_init,
            EVP_PKEY_keygen
        ;

        auto ctx = EVP_PKEY_CTX_new_from_name(null, (cast(string)algorithm).ptr, null);
        if(ctx is null)
            return opensslErrorToResult("when creating key exchange keygen context");
        scope(exit) EVP_PKEY_CTX_free(ctx);

        auto ret = EVP_PKEY_keygen_init(ctx);
        if(ret != 1)
            return opensslErrorToResult("when initialising key exchange keygen context");

        ret = EVP_PKEY_keygen(ctx, &output._ourPrivateKey);
        if(ret != 1)
            return opensslErrorToResult("when executing key exchange keygen operation");

        output._algorithm = algorithm;
        output._weAreTheClient = true;
        return Result.noError;
    }

    Result withOurClientShare(
        scope Result delegate(scope const(ubyte)[] clientShareBytes) @safe @nogc nothrow callback,
    ) @trusted @nogc nothrow
    in(this._weAreTheClient, "bug: withOurClientShare can only be called when we're the client")
    in(this._ourPrivateKey !is null, "bug: cannot call withOurClientShare with an uninitialised key exchange")
    {
        import juptune.crypto2.openssl.binding :
            EVP_PKEY_get_raw_public_key
        ;

        if(this._clientShareSelectedBuffer.length == 0)
        {
            const size = this.clientShareSizeInBytes();
            if(size <= MAX_CLIENT_SHARE_SIZE_FOR_STACK)
                this._clientShareSelectedBuffer = this._clientShareStackBuffer[0..size];
            else
            {
                this._clientShareHeapBuffer.length = size;
                this._clientShareSelectedBuffer = this._clientShareHeapBuffer.slice[0..size];
            }

            auto length = this._clientShareSelectedBuffer.length;
            const ret = EVP_PKEY_get_raw_public_key(
                this._ourPrivateKey, 
                this._clientShareSelectedBuffer.ptr, 
                &length
            );
            if(ret != 1)
            {
                // (For safety)
                this._clientShareSelectedBuffer[] = 0;
                this._clientShareSelectedBuffer   = null;
                return opensslErrorToResult("when fetching raw public key as client share for key exchange");
            }

            assert(length == size, "bug: OpenSSL gave us a differently sized key?");
        }

        return callback(this._clientShareSelectedBuffer);
    }

    Result withSecretFromTheirServerShare(
        scope const(ubyte)[] serverShare,
        scope Result delegate(scope const(ubyte)[] sharedSecret) @trusted @nogc nothrow callback,
    ) @trusted @nogc nothrow
    in(this._weAreTheClient, "bug: withSecretFromTheirServerShare can only be called when we're the client")
    in(this._ourPrivateKey !is null, "bug: cannot call withSecretFromTheirServerShare with an uninitialised key exchange") // @suppress(dscanner.style.long_line)
    in(this._theirPublicKey is null, "bug: cannot call withSecretFromTheirServerShare multiple times")
    in(serverShare.length == this.serverShareSizeInBytes, "bug: serverShare.length != serverShareSizeInBytes")
    {
        import juptune.crypto2.openssl.binding :
            EVP_PKEY_new_raw_public_key_ex,
            EVP_PKEY_CTX_new,
            EVP_PKEY_CTX_free,
            EVP_PKEY_derive_init,
            EVP_PKEY_derive_set_peer,
            EVP_PKEY_derive
        ;

        if(this.usesEncapsulation)
        {
            assert(false, "TODO: Deencapsulate value");
        }
        else // (Their serverShare is a public key we use to derive the secret from)
        {
            this._theirPublicKey = EVP_PKEY_new_raw_public_key_ex(
                null, 
                (cast(string)this._algorithm).ptr,
                null,
                key: serverShare.ptr,
                keylen: serverShare.length
            );

            auto ctx = EVP_PKEY_CTX_new(this._ourPrivateKey, null);
            if(ctx is null)
                return opensslErrorToResult("when creating key derive context for server share");
            scope(exit) EVP_PKEY_CTX_free(ctx);

            auto ret = EVP_PKEY_derive_init(ctx);
            if(ret != 1)
                return opensslErrorToResult("when initialising key derive context for server share");

            ret = EVP_PKEY_derive_set_peer(ctx, this._theirPublicKey);
            if(ret != 1)
                return opensslErrorToResult("when setting key derive peer for server share");

            ubyte[MAX_SHARED_SECRET_SIZE] sharedSecret;
            auto length = sharedSecret.length;

            ret = EVP_PKEY_derive(ctx, &sharedSecret[0], &length);
            if(ret != 1)
                return opensslErrorToResult("when deriving shared secret for server share");

            assert(length == this.sharedSecretSizeInBytes, "bug: OpenSSL gave us a differently sized secret");
            return callback(sharedSecret[0..length]);
        }
    }

    size_t clientShareSizeInBytes() @safe @nogc nothrow pure const
    {
        final switch(this._algorithm) with(Algorithm)
        {
            case FAILSAFE: assert(false, "FAILSAFE");

            case x25519:         return 32;
            case x25519MlKem768: return 1216; // As per RFC10024 4.1
        }
    }

    size_t serverShareSizeInBytes() @safe @nogc nothrow pure const
    {
        final switch(this._algorithm) with(Algorithm)
        {
            case FAILSAFE: assert(false, "FAILSAFE");

            case x25519:         return 32;
            case x25519MlKem768: return 1120; // As per RFC10024 4.2
        }
    }

    size_t sharedSecretSizeInBytes() @safe @nogc nothrow pure const
    {
        final switch(this._algorithm) with(Algorithm)
        {
            case FAILSAFE: assert(false, "FAILSAFE");

            case x25519:         return 32;
            case x25519MlKem768: return 64; // As per RFC10024 4.3
        }
    }

    private bool usesEncapsulation() @safe @nogc nothrow pure const
    {
        final switch(this._algorithm) with(Algorithm)
        {
            case FAILSAFE: assert(false, "FAILSAFE");

            case x25519:         return false;
            case x25519MlKem768: return true;
        }
    }
}