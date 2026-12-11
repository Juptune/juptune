/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.kdf;

import juptune.core.util                       : Result;
import juptune.crypto2.openssl.wrapper.helpers : opensslErrorToResult;

private shared struct OpenSslKdf
{
    import juptune.crypto2.openssl.binding : EVP_KDF;

    enum Algorithm
    {
        FAILSAFE,
        hkdf,
    }

    // (These are set by the module ctor)
    __gshared OpenSslKdf[Algorithm] g_byAlgorithm;

    private
    {
        EVP_KDF*    _handle;
        Algorithm   _algorithm;
        string      _opensslIdentifier;

        invariant(this._handle !is null, "bug: attempted to use an uninitialised KDF algorithm");
    }

    package(juptune.crypto2) EVP_KDF* handle() @trusted @nogc nothrow const => cast(EVP_KDF*)this._handle; // (remove implicit shared)

    /// Returns: The identifier used by OpenSSL to refer to this cipher.
    string identifier() @safe @nogc nothrow const => this._opensslIdentifier;
}

// We only need to fetch the EVP_KDF for each algorithm a single time, so we'll do it on startup
shared static this()
{
    import juptune.crypto2.openssl.binding : EVP_KDF_fetch;

    OpenSslKdf[OpenSslKdf.Algorithm] byAlgorithm;

    void load(OpenSslKdf.Algorithm alg, string name)
    {
        auto md = cast(shared)EVP_KDF_fetch(null, name.ptr, null);
        assert(md !is null, "Fetch failed for: "~name);
        byAlgorithm[alg] = OpenSslKdf(md, alg, name);
    }

    with(OpenSslKdf.Algorithm)
    {
        load(hkdf, "HKDF");
    }

    OpenSslKdf.g_byAlgorithm = byAlgorithm;
}

/++++ Per-algorithm wrappers (since each KDF has weird parameters) ++++/

private mixin template Ctx()
{
    import juptune.crypto2.openssl.binding : EVP_KDF_CTX, EVP_KDF_CTX_free;

    private
    {
        EVP_KDF_CTX* _handle;
        // invariant(this._handle !is null, "bug: tried to use a Ctx who's handle is null");
    }

    ~this() @trusted @nogc nothrow
    {
        if(this._handle is null)
            return;

        EVP_KDF_CTX_free(this._handle);
        this._handle = null;
    }
}

/++
 + A wrapper around OpenSSL's HKDF implementation.
 +
 + Notes:
 +  This is a RAII struct that will release the underlying `EVP_KDF_CTX`.
 + ++/
struct OpenSslHkdf
{
    import juptune.crypto2.openssl.wrapper.digest : OpenSslMessageDigest;

    mixin Ctx;

    private
    {
        string _digestId;
    }

    @disable this(this);

    static Result make(OpenSslMessageDigest.Algorithm digest, scope out OpenSslHkdf output) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : EVP_KDF_CTX_new;

        output._handle = EVP_KDF_CTX_new(OpenSslKdf.g_byAlgorithm[OpenSslKdf.Algorithm.hkdf].handle);
        if(output._handle is null)
            return opensslErrorToResult("when creating HKDF context"); 

        switch(digest) with(OpenSslMessageDigest.Algorithm)
        {
            default: assert(false, "bug: digest is an invalid value. Only sha256, sha384, and sha512 are supported");

            case sha256:
            case sha384:
            case sha512:
                output._digestId = OpenSslMessageDigest.g_byAlgorithm[digest].identifier;
                break;
        }

        return Result.noError;
    }

    Result extract(
        scope const(ubyte)[] keyingMaterial,
        scope const(ubyte)[] salt,
        scope ubyte[]        outNewKey,
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding              : EVP_KDF_derive, EVP_KDF_CTX_reset;
        import juptune.crypto2.openssl.wrapper.parambuilder : OpenSslParameters, opensslBuildParameters;
        
        static struct Params
        {
            const(ubyte)[] key;
            const(ubyte)[] salt;
            string digest;
            string mode = "EXTRACT_ONLY";
        }
        Params paramInfo;
        paramInfo.key = keyingMaterial;
        paramInfo.salt = salt;
        paramInfo.digest = this._digestId;

        EVP_KDF_CTX_reset(this._handle);

        OpenSslParameters params;
        auto result = opensslBuildParameters(paramInfo, params);
        if(result.isError)
            return result.wrapError("when creating parameters for extracting via HKDF");

        auto ret = EVP_KDF_derive(this._handle, outNewKey.ptr, outNewKey.length, params.handle);
        if(ret != 1)
            return opensslErrorToResult("when performing a HKDF extract");

        return Result.noError;
    }

    Result expand(
        scope const(ubyte)[] keyingMaterial,
        scope const(ubyte)[] label,
        scope ubyte[]        outNewKey,
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding              : EVP_KDF_derive, EVP_KDF_CTX_reset;
        import juptune.crypto2.openssl.wrapper.parambuilder : OpenSslParameters, opensslBuildParameters;
        
        static struct Params
        {
            const(ubyte)[] key;
            const(ubyte)[] info;
            string digest;
            string mode = "EXPAND_ONLY";
        }
        Params paramInfo;
        paramInfo.key = keyingMaterial;
        paramInfo.info = label;
        paramInfo.digest = this._digestId;

        EVP_KDF_CTX_reset(this._handle);

        OpenSslParameters params;
        auto result = opensslBuildParameters(paramInfo, params);
        if(result.isError)
            return result.wrapError("when creating parameters for expanding via HKDF");

        auto ret = EVP_KDF_derive(this._handle, outNewKey.ptr, outNewKey.length, params.handle);
        if(ret != 1)
            return opensslErrorToResult("when performing a HKDF expand");

        return Result.noError;
    }
}