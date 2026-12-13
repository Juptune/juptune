/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.pkey;

import juptune.core.util : Result;

private mixin template Pkey()
{
    import juptune.crypto2.openssl.binding : EVP_PKEY, EVP_PKEY_free;

    private
    {
        EVP_PKEY* _pkey;
        bool      _hasPrivateKey;

        invariant(this._pkey !is null, "bug: tried to use a Pkey who's handle is null");
    }

    @disable this(this);

    ~this() @trusted @nogc nothrow
    {
        if(this._pkey is null)
            return;

        EVP_PKEY_free(this._pkey);
        this._pkey = null;
    }

    /// Returns: `true` if this key contains the private key/is a keypair, `false` if this is just a public key.
    bool hasPrivateKey() @safe @nogc nothrow const => this._hasPrivateKey;
}

private mixin template Ctx()
{
    import juptune.crypto2.openssl.binding : EVP_PKEY_CTX, EVP_PKEY_CTX_free;
    import juptune.crypto.openssl;
    import juptune.crypto2.openssl.evp;

    private
    {
        EVP_PKEY_CTX* _handle;
        invariant(this._handle !is null, "bug: tried to use a Ctx who's handle is null");
    }

    ~this() @trusted @nogc nothrow
    {
        if(this._handle is null)
            return;

        EVP_PKEY_CTX_free(this._handle);
        this._handle = null;
    }
}

/++++ Keys ++++/

/++
 + A wrapper around an OpenSSL EVP_PKEY containing an RSA key.
 +
 + Notes:
 +  This is a RAII struct, the underlying key is freed once this struct has dtored.
 + ++/
struct OpenSslRsaKey
{
    mixin Pkey;

    import juptune.crypto2.openssl.binding :
        RSA_NO_PADDING,
        RSA_PKCS1_OAEP_PADDING,
        RSA_PKCS1_PADDING,
        RSA_PKCS1_PSS_PADDING,
        RSA_PKCS1_WITH_TLS_PADDING,
        RSA_X931_PADDING
    ;
    import juptune.crypto2.openssl.wrapper : OpenSslMessageDigest;

    /// An enum containing all of the valid padding modes when using RSA keys for certain operations (e.g. signature verification)
    enum Padding
    {
        FAILSAFE,
        none            = RSA_NO_PADDING,
        pkcs1Oaep       = RSA_PKCS1_OAEP_PADDING,
        pkcs1           = RSA_PKCS1_PADDING,
        pkcs1Pss        = RSA_PKCS1_PSS_PADDING,
        pkcs1WithTls    = RSA_PKCS1_WITH_TLS_PADDING,
        x931            = RSA_X931_PADDING
    }

    /++
     + Loads an RSA public key from the raw DER encoding of an `RSAPublicKey` ASN.1 construct.
     +
     + This generally isn't useful unless you're working with some other ASN.1-related thing, such as x.509 certs.
     +
     + Notes:
     +  If this function returns an error, `output` is guarenteed to be invalid for use.
     +
     +  The data is effectively copied, so no need to keep `asn1PublicKeyBytes` alive.
     +
     + Params:
     +  asn1PublicKeyBytes = The bytes making up the DER encoded RSAPublicKey.
     +  output             = The result to write into.
     +
     + Throws:
     +  Anything that `OpenSslRsaKey.fromBigEndianBytes` can throw.
     +
     +  Anything that `asn1DecodeComponentHeader` can throw.
     +
     +  Anything that `RSAPublicKey.fromDecoding` can throw (`Asn1DecodeError`).
     +
     +  `Asn1DecodeError.identifierHasInvalidClass` if the initial ASN.1 value in `asn1PublicKeyBytes` has an invalid class.
     +
     +  `Asn1DecodeError.identifierHasInvalidTag` if the initial ASN.1 value in `asn1PublicKeyBytes` has an invalid tag.
     + ++/
    static Result fromAsn1RsaPublicKeyBytes(
        scope const(ubyte)[]    asn1PublicKeyBytes,
        scope out OpenSslRsaKey output,
    ) @nogc nothrow
    {
        import juptune.data.buffer : MemoryReader;
        import juptune.asn1.decode.bcd.encoding : 
            Asn1ComponentHeader, 
            Asn1Ruleset, 
            Asn1Identifier,
            Asn1DecodeError,
            asn1DecodeComponentHeader 
        ;

        import juptune.asn1.generated.raw.PKIX1Algorithms88_1_3_6_1_5_5_7_0_17 :
            RSAPublicKey
        ;

        auto keyReader = MemoryReader(asn1PublicKeyBytes);

        Asn1ComponentHeader anchorKeyHeader;
        auto result = asn1DecodeComponentHeader!(Asn1Ruleset.der)(keyReader, anchorKeyHeader);
        if(result.isError)
            return result.wrapError("when decoding RSA public key header:");
        
        if(anchorKeyHeader.identifier.class_ != Asn1Identifier.Class.universal)
            return Result.make(Asn1DecodeError.identifierHasInvalidClass, "expected RsaPublicKey class to be universal"); // @suppress(dscanner.style.long_line)
        if(anchorKeyHeader.identifier.tag != 16)
            return Result.make(Asn1DecodeError.identifierHasInvalidTag, "expected RsaPublicKey tag to be 16 (default for SEQUENCE)"); // @suppress(dscanner.style.long_line)

        RSAPublicKey asn1PublicKey;
        result = asn1PublicKey.fromDecoding!(Asn1Ruleset.der)(keyReader, anchorKeyHeader.identifier);
        if(result.isError)
            return result.wrapError("when decoding RSA public key body:");

        return OpenSslRsaKey.fromBigEndianBytes(
            asn1PublicKey.getModulus().rawBytes,
            asn1PublicKey.getPublicExponent().rawBytes,
            null,
            output
        );
    }

    /++
     + Loads an RSA public key from its raw modulus and exponent, and optionally loads a private key from its
     + private exponent.
     +
     + Notes:
     +  `modulus`, `exponent`, and `privateKeyExponentOrNull` are to be treated as Big Integers encoded in a big endian format.
     +
     +  It's recommended to zero out the memory of `privateKeyExponentOrNull` after calling this function.
     +
     +  The data is effectively copied, so no need to keep any of the input parameters alive.
     +
     + Params:
     +  modulus                  = The RSA modulus "n" value.
     +  exponent                 = The RSA public exponent "e" value.
     +  privateKeyExponentOrNull = The RSA private exponent "d" value. If null then only the public part of the RSA key is loaded.
     +
     + Throws:
     +  `OpenSslError.error` if any OpenSSL API produces an error.
     + ++/
    static Result fromBigEndianBytes(
        scope const(ubyte)[]    modulus,
        scope const(ubyte)[]    exponent,
        scope const(ubyte)[]    privateKeyExponentOrNull,
        scope out OpenSslRsaKey output,
    ) @trusted @nogc nothrow
    in(modulus.length > 0, "bug: modulus is empty")
    in(exponent.length > 0, "bug: exponent is empty")
    {
        import std.typecons : Nullable;

        import juptune.crypto2.openssl.binding : OSSL_PARAM;
        import juptune.crypto2.openssl.wrapper : OpenSslBigNum, OpenSslBigNumSensitive;

        static struct Params
        {
            OpenSslBigNum n;
            OpenSslBigNum e;
            Nullable!OpenSslBigNumSensitive d;
        }

        Params params;
        params.n = OpenSslBigNum.fromBigEndianBytes(modulus);
        params.e = OpenSslBigNum.fromBigEndianBytes(exponent);
        if(privateKeyExponentOrNull.length > 0)
            params.d = OpenSslBigNumSensitive.fromBigEndianBytes(privateKeyExponentOrNull);

        FromDataContext ctx;
        auto result = FromDataContext.fromName("RSA", ctx);
        if(result.isError)
            return result.wrapError("when creating RSA key creation context:");

        result = ctx.execute(
            includePrivateKey: privateKeyExponentOrNull.length > 0,
            params: params,
            output: output
        );
        if(result.isError)
            return result;

        return Result.noError;
    }

    /++
     + Constructs an `OpenSslVerifySignatureContext` configured with this RSA key, using the given message
     + digest and RSA-specific padding mode, and passes it to a scoped callback.
     +
     + You can then use the `OpenSslVerifySignatureContext` to perform signature verification.
     +
     + Notes:
     +  It goes without saying but please don't try to escape `OpenSslVerifySignatureContext` - its lifetime is designed
     +  to end the moment this function returns.
     +
     + Params:
     +  digest      = The message digest algorithm to use when calculating the hash to verify.
     +  padMode     = The padding mode to use when calculating the hash to verify.
     +  callback    = The user-provided callback to call after constructing the `OpenSslVerifySignatureContext`.
     +
     + Throws:
     +  Anything that `callback` can throw.
     +
     +  `OpenSslError.error` if any OpenSSL API produces an error.
     + ++/
    Result withVerifySignatureContext(
        OpenSslMessageDigest digest,
        Padding padMode,
        scope Result delegate(scope ref OpenSslVerifySignatureContext ctx) @safe @nogc nothrow callback
    ) @safe @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : 
            EVP_PKEY_CTX,
            EVP_PKEY_CTX_set_rsa_padding,
            EVP_PKEY_CTX_set_signature_md
        ;

        import juptune.crypto2.openssl.wrapper : opensslErrorToResult;

        OpenSslVerifySignatureContext ctx;
        auto result = OpenSslVerifySignatureContext.make(
            pkey: this._pkey,
            digest: digest,
            output: ctx,
            configure: (scope ref EVP_PKEY_CTX* context) @nogc nothrow {
                auto ret = EVP_PKEY_CTX_set_rsa_padding(context, padMode);
                if(ret != 1)
                    return opensslErrorToResult("when setting RSA padding (EVP_PKEY_CTX_set_rsa_padding)");

                ret = EVP_PKEY_CTX_set_signature_md(context, digest.handle);
                if(ret != 1)
                    return opensslErrorToResult("when setting RSA signature MD (EVP_PKEY_CTX_set_signature_md)");

                return Result.noError;
            }
        );
        if(result.isError)
            return result.wrapError("when verifying signature using RSA key:");

        return callback(ctx);
    }
}



/++
 + A wrapper around an OpenSSL EVP_PKEY containing an EC key.
 +
 + Notes:
 +  This is a RAII struct, the underlying key is freed once this struct has dtored.
 + ++/
struct OpenSslEcKey
{
    mixin Pkey;

    import juptune.crypto2.openssl.wrapper : OpenSslMessageDigest;

    enum NamedCurve : string
    {
        FAILSAFE = "____",

        secp112r1 = "secp112r1",
        secp112r2 = "secp112r2",
        secp128r1 = "secp128r1",
        secp128r2 = "secp128r2",
        secp160k1 = "secp160k1",
        secp160r1 = "secp160r1",
        secp160r2 = "secp160r2",
        secp192k1 = "secp192k1",
        secp224k1 = "secp224k1",
        secp224r1 = "secp224r1",
        secp256k1 = "secp256k1",
        secp384r1 = "secp384r1",
        secp521r1 = "secp521r1",

        secp192r1  = "prime192v1",
        secp256r1  = "prime256v1",
        prime192v2 = "prime192v2",
        prime192v3 = "prime192v3",
        prime239v1 = "prime239v1",
        prime239v2 = "prime239v2",
        prime239v3 = "prime239v3",
        prime256v1 = "prime256v1",

        sect113r1 = "sect113r1",
        sect113r2 = "sect113r2",
        sect131r1 = "sect131r1",
        sect131r2 = "sect131r2",
        sect163k1 = "sect163k1",
        sect163r1 = "sect163r1",
        sect163r2 = "sect163r2",
        sect193r1 = "sect193r1",
        sect193r2 = "sect193r2",
        sect233k1 = "sect233k1",
        sect233r1 = "sect233r1",
        sect239k1 = "sect239k1",
        sect283k1 = "sect283k1",
        sect283r1 = "sect283r1",
        sect409k1 = "sect409k1",
        sect409r1 = "sect409r1",
        sect571k1 = "sect571k1",
        sect571r1 = "sect571r1",

        c2pnb163v1 = "c2pnb163v1",
        c2pnb163v2 = "c2pnb163v2",
        c2pnb163v3 = "c2pnb163v3",
        c2pnb176v1 = "c2pnb176v1",
        c2tnb191v1 = "c2tnb191v1",
        c2tnb191v2 = "c2tnb191v2",
        c2tnb191v3 = "c2tnb191v3",
        c2pnb208w1 = "c2pnb208w1",
        c2tnb239v1 = "c2tnb239v1",
        c2tnb239v2 = "c2tnb239v2",
        c2tnb239v3 = "c2tnb239v3",
        c2pnb272w1 = "c2pnb272w1",
        c2pnb304w1 = "c2pnb304w1",
        c2tnb359v1 = "c2tnb359v1",
        c2pnb368w1 = "c2pnb368w1",
        c2tnb431r1 = "c2tnb431r1",

        wap_wsg_idm_ecid_wtls1  = "wap-wsg-idm-ecid-wtls1",
        wap_wsg_idm_ecid_wtls3  = "wap-wsg-idm-ecid-wtls3",
        wap_wsg_idm_ecid_wtls4  = "wap-wsg-idm-ecid-wtls4",
        wap_wsg_idm_ecid_wtls5  = "wap-wsg-idm-ecid-wtls5",
        wap_wsg_idm_ecid_wtls6  = "wap-wsg-idm-ecid-wtls6",
        wap_wsg_idm_ecid_wtls7  = "wap-wsg-idm-ecid-wtls7",
        wap_wsg_idm_ecid_wtls8  = "wap-wsg-idm-ecid-wtls8",
        wap_wsg_idm_ecid_wtls9  = "wap-wsg-idm-ecid-wtls9",
        wap_wsg_idm_ecid_wtls10 = "wap-wsg-idm-ecid-wtls10",
        wap_wsg_idm_ecid_wtls11 = "wap-wsg-idm-ecid-wtls11",
        wap_wsg_idm_ecid_wtls12 = "wap-wsg-idm-ecid-wtls12",

        oakley_ec2n_3 = "Oakley-EC2N-3",
        oakley_ec2n_4 = "Oakley-EC2N-4",

        brainpoolP160r1 = "brainpoolP160r1",
        brainpoolP160t1 = "brainpoolP160t1",
        brainpoolP192r1 = "brainpoolP192r1",
        brainpoolP192t1 = "brainpoolP192t1",
        brainpoolP224r1 = "brainpoolP224r1",
        brainpoolP224t1 = "brainpoolP224t1",
        brainpoolP256r1 = "brainpoolP256r1",
        brainpoolP256t1 = "brainpoolP256t1",
        brainpoolP320r1 = "brainpoolP320r1",
        brainpoolP320t1 = "brainpoolP320t1",
        brainpoolP384r1 = "brainpoolP384r1",
        brainpoolP384t1 = "brainpoolP384t1",
        brainpoolP512r1 = "brainpoolP512r1",
        brainpoolP512t1 = "brainpoolP512t1",
        
        sm2 = "SM2",
    }

    /++
     + Loads an EC public key from its raw public key and a named curve, and optionally loads a private key.
     +
     + Notes:
     +  `privateKeyOrNull` is to be treated as a Big Integer encoded in big endian format.
     +
     +  It's recommended to zero out the memory of `privateKeyOrNull` after calling this function.
     +
     +  The data is effectively copied, so no need to keep any of the input parameters alive.
     +
     + Params:
     +  namedCurve       = The named curve to use for this key.
     +  sec1PublicKey    = The EC point encoded in the format described in SECG SEC 1.
     +  privateKeyOrNull = The private key, or null.
     +
     + Throws:
     +  `OpenSslError.error` if any OpenSSL API produces an error.
     + ++/
    static Result fromBigEndianBytes(
        NamedCurve              namedCurve,
        scope const(ubyte)[]    sec1PublicKey,
        scope const(ubyte)[]    privateKeyOrNull,
        scope out OpenSslEcKey  output,
    ) @trusted @nogc nothrow
    in(namedCurve != NamedCurve.FAILSAFE, "bug: namedCurve is FAILSAFE")
    in(sec1PublicKey.length > 0, "bug: sec1PublicKey is empty")
    {
        import std.typecons : Nullable;

        import juptune.crypto2.openssl.binding : OSSL_PARAM;
        import juptune.crypto2.openssl.wrapper : OpenSslBigNum, OpenSslBigNumSensitive;

        static struct Params
        {
            string group;
            const(ubyte)[] pub;
            Nullable!OpenSslBigNumSensitive priv;
        }

        Params params;
        params.pub = sec1PublicKey;
        params.group = namedCurve;
        if(privateKeyOrNull.length > 0)
            params.priv = OpenSslBigNumSensitive.fromBigEndianBytes(privateKeyOrNull);

        FromDataContext ctx;
        auto result = FromDataContext.fromName("EC", ctx);
        if(result.isError)
            return result.wrapError("when creating EC key creation context:");

        result = ctx.execute(
            includePrivateKey: privateKeyOrNull.length > 0,
            params: params,
            output: output
        );
        if(result.isError)
            return result;

        return Result.noError;
    }

    /++
     + Constructs an `OpenSslVerifySignatureContext` configured with this EC key, using the given message
     + digest, and passes it to a scoped callback.
     +
     + You can then use the `OpenSslVerifySignatureContext` to perform signature verification.
     +
     + Notes:
     +  It goes without saying but please don't try to escape `OpenSslVerifySignatureContext` - its lifetime is designed
     +  to end the moment this function returns.
     +
     + Params:
     +  digest      = The message digest algorithm to use when calculating the hash to verify.
     +  callback    = The user-provided callback to call after constructing the `OpenSslVerifySignatureContext`.
     +
     + Throws:
     +  Anything that `callback` can throw.
     +
     +  `OpenSslError.error` if any OpenSSL API produces an error.
     + ++/
    Result withVerifySignatureContext(
        OpenSslMessageDigest digest,
        scope Result delegate(scope ref OpenSslVerifySignatureContext ctx) @safe @nogc nothrow callback
    ) @safe @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : 
            EVP_PKEY_CTX,
            EVP_PKEY_CTX_set_signature_md
        ;

        import juptune.crypto2.openssl.wrapper : opensslErrorToResult;

        OpenSslVerifySignatureContext ctx;
        auto result = OpenSslVerifySignatureContext.make(
            pkey: this._pkey,
            digest: digest,
            output: ctx,
            configure: (scope ref EVP_PKEY_CTX* context) @nogc nothrow {
                auto ret = EVP_PKEY_CTX_set_signature_md(context, digest.handle);
                if(ret != 1)
                    return opensslErrorToResult("when setting EC signature MD (EVP_PKEY_CTX_set_signature_md)");

                return Result.noError;
            }
        );
        if(result.isError)
            return result.wrapError("when verifying signature using EC key:");

        return callback(ctx);
    }
}

/++++ Contexts ++++/

/++ 
 + Wrapper around an EVP_PKEY_CTX configured for performing signature verifying.
 +
 + This type should never be constructed manually, please use e.g. `OpenSslRsaKey.withVerifySignatureContext`.
 + ++/
struct OpenSslVerifySignatureContext
{
    mixin Ctx;

    import juptune.crypto2.openssl.binding : EVP_PKEY;
    import juptune.crypto2.openssl.wrapper : OpenSslMessageDigest;

    private
    {
        OpenSslMessageDigest _digest;
    }

    // This struct should only ever get constructed by this module, never by user code.
    @disable this(this);

    private static Result make(ConfigureFuncT)(
        scope EVP_PKEY*                         pkey,
        scope ConfigureFuncT                    configure,
        const OpenSslMessageDigest              digest,
        scope out OpenSslVerifySignatureContext output,
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : 
            EVP_PKEY_CTX_new,
            EVP_PKEY_verify_init
        ;

        import juptune.crypto2.openssl.wrapper : opensslErrorToResult;

        auto ctx = EVP_PKEY_CTX_new(pkey, null);
        if(ctx is null)
            return opensslErrorToResult("when creating verify signature context (EVP_PKEY_CTX_new)");
        output._handle = ctx;
        output._digest = cast()digest;

        auto ret = EVP_PKEY_verify_init(ctx);
        if(ret != 1)
        {
            output = OpenSslVerifySignatureContext.init; // To free the handle
            return opensslErrorToResult("when intialising verify signature context (EVP_PKEY_verify_init)");
        }

        auto result = configure(ctx);
        if(result.isError)
        {
            output = OpenSslVerifySignatureContext.init; // To free the handle
            return result;
        }

        return Result.noError;
    }

    /++
     + Computes a hash of `gotDataToHash` using the digest algorithm configured for this context 
     + and then passes it into `verifyExistingHash`.
     +
     + Use this function if you don't already have a pre-calculated hash to use.
     +
     + Params:
     +  expectedSignature = The signature that should be generated by using the public key configured for this context against the computed hash of `gotDataToHash`.
     +  gotDataToHash     = The data to hash, and then calculate a signature of the hash for.
     +  isAMatch          = `true` if `expectedSignature` matches, `false` if not.
     +
     + Throws:
     +  Anything that `OpenSslMessageDigest.digest` can throw.
     +
     +  Anything that `verifyExistingHash` can throw.
     + ++/
    Result verifyComputedHash(
        scope const(ubyte)[] expectedSignature,
        scope const(ubyte)[] gotDataToHash,
        scope out bool       isAMatch,
    ) @safe @nogc nothrow
    {
        ubyte[OpenSslMessageDigest.MAX_HASH_SIZE] hashBuffer;
        ubyte[] sliceOfBuffer = hashBuffer[0..this._digest.hashSizeInBytes];

        auto result = this._digest.digest(gotDataToHash, sliceOfBuffer);
        if(result.isError)
            return result.wrapError("when hashing data for signature verification");

        return this.verifyExistingHash(expectedSignature, sliceOfBuffer, isAMatch);
    }

    /++
     + Computes a signature of `gotHash` using the public key configured for this context, and verifies
     + that is matches the `expectedSignature`.
     +
     + Use this function if you already have a pre-calculated has to use.
     +
     + Params:
     +  expectedSignature = The signature that should be generated by using the public key configured for this context against `gotHash`.
     +  gotHash           = The precomputed hash to generate and verify the siganture for.
     +  isAMatch          = `true` if `expectedSignature` matches, `false` if not.
     +
     + Throws:
     +  `OpenSslError.error` if the OpenSSL API produces an error.
     + ++/
    Result verifyExistingHash(
        scope const(ubyte)[] expectedSignature,
        scope const(ubyte)[] gotHash,
        scope out bool       isAMatch,
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : EVP_PKEY_verify;
        import juptune.crypto2.openssl.wrapper : opensslErrorToResult;

        auto ret = EVP_PKEY_verify(
            this._handle,
            sig: expectedSignature.ptr,
            siglen: expectedSignature.length,
            tbs: gotHash.ptr,
            tbslen: gotHash.length
        );
        if(ret < 0)
            return opensslErrorToResult("when verifying signature (EVP_PKEY_verify)");

        isAMatch = (ret == 1);
        return Result.noError;
    }
}

private struct FromDataContext
{
    mixin Ctx;

    static Result fromName(string keyAlgName, scope out FromDataContext output) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : 
            EVP_PKEY_CTX_new_from_name,
            EVP_PKEY_fromdata_init
        ;

        import juptune.crypto2.openssl.wrapper : opensslErrorToResult;

        auto ctx = EVP_PKEY_CTX_new_from_name(null, keyAlgName.ptr, null);
        if(ctx is null)
            return opensslErrorToResult("when creating new key context (EVP_PKEY_CTX_new_from_name)");
        output._handle = ctx;

        auto ret = EVP_PKEY_fromdata_init(ctx);
        if(ret != 1)
        {
            output = FromDataContext.init; // To free the handle
            return opensslErrorToResult("when initialising new key context (EVP_PKEY_fromdata_init)");
        }

        return Result.noError;
    }

    Result execute(ParamsT, PkeyT)(
        bool                includePrivateKey,
        scope ref ParamsT   params,
        scope out PkeyT     output
    ) @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : 
            EVP_PKEY_fromdata,
            EVP_PKEY_PUBLIC_KEY,
            EVP_PKEY_KEYPAIR,
            OSSL_PARAM
        ;

        import juptune.crypto2.openssl.wrapper : 
            OpenSslParameters,
            OpenSslParametersSensitive,
            opensslBuildParameters,
            opensslErrorToResult
        ;

        // (If we have a private key, then we want to use the sensitive version of parameters)
        OpenSslParameters builtParams;
        OpenSslParametersSensitive builtParamsSensitive;
        OSSL_PARAM* paramsHandle;

        if(includePrivateKey)
        {
            auto result = opensslBuildParameters(params, builtParamsSensitive);
            if(result.isError)
                return result.wrapError("when building parameters for making an RSA key");
            paramsHandle = builtParamsSensitive.handle;
        }
        else
        {
            auto result = opensslBuildParameters(params, builtParams);
            if(result.isError)
                return result.wrapError("when building parameters for making an RSA key");
            paramsHandle = builtParams.handle;
        }
        assert(paramsHandle !is null, "bug: a handle wasn't generated?");

        auto ret = EVP_PKEY_fromdata(
            this._handle,
            &output._pkey,
            (includePrivateKey) ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
            paramsHandle
        );
        if(ret != 1)
            return opensslErrorToResult("when creating a key (EVP_PKEY_fromdata)");

        output._hasPrivateKey = includePrivateKey;
        return Result.noError;
    }
}