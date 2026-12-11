/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.http.tls.encryption;

import std.digest.sha : SHA, SHA256;
import std.sumtype    : SumType;
import std.traits     : isInstanceOf;

import juptune.core.util               : Result;
import juptune.crypto2.openssl.wrapper : OpenSslCipher, OpenSslMessageDigest, OpenSslHkdf;

private enum isShaDigest(T) = isInstanceOf!(SHA, T);

/// SumType of all supported encryption providers
package alias SomeEncryptionProvider = SumType!(
    EncryptionProvider_TLS_CHACHA20_POLY1305_SHA256,
);

/// Provides the ability to use a specific cipher + hash algorithm pair to begin encrypting/decrypting TLS traffic.
package struct EncryptionProvider(
    OpenSslCipher.Algorithm CipherAlg, 
    OpenSslMessageDigest.Algorithm DigestAlg, 
    ShaDigestT, 
    size_t NonceSize, 
    size_t AeadTagSize
)
if(isShaDigest!ShaDigestT)
{
    import std.traits : ReturnType;

    import juptune.core.util               : StateMachineTypes;
    import juptune.crypto2.openssl.wrapper : OpenSslCipherInstanceAead;
    import juptune.data                    : MemoryWriter;
    import juptune.http.tls.models         : TlsCiphertext, TlsPlaintext;

    enum HASH_SIZE = ReturnType!(ShaDigestT.finish).length;
    enum TAG_SIZE  = AeadTagSize;
    enum IV_SIZE   = NonceSize;

    private
    {
        enum State
        {
            FAILSAFE,
            waitingToDeriveEarlySecrets,
            readyToEncryptForHandshakeOnly,
            readyToEncrypt,
        }

        alias Machine = StateMachineTypes!(State, void*);
        alias StateMachine = Machine.Static!([
            Machine.Transition(State.waitingToDeriveEarlySecrets,       State.readyToEncryptForHandshakeOnly),
            Machine.Transition(State.readyToEncryptForHandshakeOnly,    State.readyToEncrypt),
        ]);

        ubyte[HASH_SIZE] _masterSecret;

        // The traffic secrets; keys, and IVs intially are set to the "early traffic" values, and later updated to their "application" values once the handshake is done.
        ubyte[HASH_SIZE] _clientTrafficSecret;
        ubyte[HASH_SIZE] _serverTrafficSecret;

        ubyte[HASH_SIZE] _serverKey;
        ubyte[IV_SIZE]   _serverIv;

        ubyte[HASH_SIZE] _clientKey;
        ubyte[IV_SIZE]   _clientIv;

        size_t _sequenceWriteNumber;
        size_t _sequenceReadNumber;

        OpenSslCipherInstanceAead _cipher;
        OpenSslHkdf               _hkdf;
        StateMachine              _state;
    }

    ~this()
    {
        this._masterSecret[] = 0;
        this._clientTrafficSecret[] = 0;
        this._serverTrafficSecret[] = 0;
        this._serverKey[] = 0;
        this._serverIv[] = 0;
        this._clientKey[] = 0;
        this._clientIv[] = 0;
    }

    this(bool _) @trusted @nogc nothrow
    {
        import juptune.core.util : resultAssert;

        OpenSslCipherInstanceAead.fromCipher(
            OpenSslCipher.g_byAlgorithm[CipherAlg],
            this._cipher
        ).resultAssert;

        OpenSslHkdf.make(DigestAlg, this._hkdf).resultAssert;

        this._state = StateMachine(State.waitingToDeriveEarlySecrets);
    }

    /// Derives: The early handshake traffic secrets; the "master secret", and the early handshake traffic encryption keys.
    Result deriveEarlySecrets(
        ShaDigestT           clientHello_serverHello_transcript,
        scope const(ubyte)[] sharedSecret, // From the key exchange algorithm
    ) @safe @nogc nothrow
    in(this._state.mustBeIn(State.waitingToDeriveEarlySecrets))
    {
        auto result = this.deriveHandshakeSecrets(clientHello_serverHello_transcript.finish(), sharedSecret);
        if(result.isError)
            return result.wrapError("when deriving handshake secrets:");

        result = this.deriveTrafficKeys();
        if(result.isError)
            return result.wrapError("when deriving handshake traffic keys:");

        this._state.mustTransition!(State.waitingToDeriveEarlySecrets, State.readyToEncryptForHandshakeOnly);
        return Result.noError;
    }

    /// Derives: The "application"/"final" traffic secrets; and the final traffic encryption keys.
    Result deriveFinalSecrets(ShaDigestT finalTranscript) @safe @nogc nothrow
    in(this._state.mustBeIn(State.readyToEncryptForHandshakeOnly))
    {
        auto result = this.deriveApplicationSecrets(finalTranscript.finish());
        if(result.isError)
            return result.wrapError("when deriving final secrets:");

        result = this.deriveTrafficKeys();
        if(result.isError)
            return result.wrapError("when deriving final traffic keys:");

        this._state.mustTransition!(State.readyToEncryptForHandshakeOnly, State.readyToEncrypt);
        return Result.noError;
    }

    Result createFinishedSignature(
        ShaDigestT          transcript,
        scope out ubyte[64] buffer,
        scope out ubyte[]   outUsedBuffer,
        bool                forClient,
    ) @safe @nogc nothrow
    in(this._state.mustBeIn(State.readyToEncryptForHandshakeOnly))
    {
        import std.digest.hmac : HMAC;

        const transcriptHash = transcript.finish();

        ubyte[HASH_SIZE] finishedKey;
        auto result = tlsHkdfExpandLabel(
            finishedKey, 
            "finished", 
            null, 
            (forClient) ? this._clientTrafficSecret : this._serverTrafficSecret, 
            this._hkdf
        );
        if(result.isError)
            return result;

        auto h = HMAC!SHA256(finishedKey);
        h.put(transcriptHash);
        const gotHash = h.finish();

        buffer[0..gotHash.length] = gotHash;
        outUsedBuffer = buffer[0..gotHash.length];

        return Result.noError;
    }

    Result decryptRecordInPlace(
        scope ubyte[]                          encryptedRecord,
        bool                                   asClient,
        bool                                   isForHandshake,
        scope out TlsCiphertext.InnerPlaintext inner,
    ) @trusted @nogc nothrow
    {
        import juptune.http.tls.common : TlsError;

        if(isForHandshake)
            this._state.mustBeIn(State.readyToEncryptForHandshakeOnly);
        else
            this._state.mustBeIn(State.readyToEncrypt);

        const writerIv  = (asClient) ? this._serverIv : this._clientIv;
        const writerKey = (asClient) ? this._serverKey : this._clientKey;

        // Setup nonce
        ubyte[IV_SIZE] nonce;
        auto writer = MemoryWriter(nonce[$-8..$]);
        auto success = writer.putU64BE(this._sequenceReadNumber++);
        assert(success);
        foreach(i, ref byte_; nonce)
            byte_ ^= writerIv[i];

        // Setup additional data
        ubyte[1 + 2 + 2] additionalData; // opaque_type + legacy_record_version + length
        additionalData[0] = TlsPlaintext.ContentType.applicationData;
        additionalData[1] = 0x03;
        additionalData[2] = 0x03;
        writer = MemoryWriter(additionalData[3..5]);
        success = writer.putU16BE(cast(ushort)encryptedRecord.length);
        assert(success);

        // Decrypt in place
        auto cipherText = encryptedRecord[0..$-TAG_SIZE];
        auto cipherTag  = encryptedRecord[$-TAG_SIZE..$];

        auto result = this._cipher.decryptInPlace(
            key: writerKey,
            iv: nonce,
            additionalData: additionalData,
            inoutToDecrypt: cipherText,
            inAeadTag: cipherTag,
        );
        if(result.isError)
        {
            result.changeErrorType(TlsError.alertBadRecordMac);
            return result.wrapError("when decrypting encrypted record");
        }

        // Figure out where the padding is, then move fill out the TlsInnerplaintext struct
        // There's _surely_ a better way to do this, right?
        const innerPlaintext = cipherText; // (Same byte range, just renaming for clarity)
        ptrdiff_t lastSetByte = cast(ptrdiff_t)innerPlaintext.length - 1;
        for(; lastSetByte > -1; lastSetByte--)
        {
            if(innerPlaintext[lastSetByte] != 0)
                break;
        }
        assert(lastSetByte > 0, "TODO: handle this");

        inner.type = cast(TlsPlaintext.ContentType)innerPlaintext[lastSetByte];
        inner.content = innerPlaintext[0..lastSetByte];

        switch(inner.type) with(TlsPlaintext.ContentType)
        {
            case invalid, MAX:
            default:
                return Result.make(TlsError.alertIllegalParameter, "TlsInnerplaintext has an invalid content type");

            case changeCipherSpec, alert, handshake, applicationData:
                break;
        }

        return Result.noError;
    }

    Result encryptRecordInPlace(
        scope ref MemoryWriter encryptedWriter,
        scope ubyte[]          plaintextRecord, 
        bool                   asClient,
        bool                   isForHandshake,
    ) @trusted @nogc nothrow
    {
        import juptune.http.tls.common : TlsError;

        if(isForHandshake)
            this._state.mustBeIn(State.readyToEncryptForHandshakeOnly);
        else
            this._state.mustBeIn(State.readyToEncrypt);

        const writerIv  = (asClient) ? this._clientIv : this._serverIv;
        const writerKey = (asClient) ? this._clientKey : this._serverKey;

        // Setup nonce
        ubyte[IV_SIZE] nonce;
        auto writer = MemoryWriter(nonce[$-8..$]);
        auto success = writer.putU64BE(this._sequenceWriteNumber++);
        assert(success);
        foreach(i, ref byte_; nonce)
            byte_ ^= writerIv[i];

        // Setup additional data
        ubyte[1 + 2 + 2] additionalData; // opaque_type + legacy_record_version + length
        additionalData[0] = TlsPlaintext.ContentType.applicationData;
        additionalData[1] = 0x03;
        additionalData[2] = 0x03;
        writer = MemoryWriter(additionalData[3..5]);
        success = writer.putU16BE(cast(ushort)(plaintextRecord.length + TAG_SIZE));
        assert(success);

        // Encrypt in place
        assert(encryptedWriter.usedBuffer.ptr is plaintextRecord.ptr, "bug: encryptedWriter's start is not the same as plaintextRecord's start"); // @suppress(dscanner.style.long_line)

        encryptedWriter.goForward(plaintextRecord.length);
        if(encryptedWriter.bytesLeft < TAG_SIZE)
            return Result.make(TlsError.dataExceedsBuffer, "ran out of space in buffer (for additional data) when preparing to encrypt data"); // @suppress(dscanner.style.long_line)

        encryptedWriter.goForward(TAG_SIZE);
        auto sliceForTag = encryptedWriter.usedBuffer[$-TAG_SIZE..$];

        auto result = this._cipher.encryptInPlace(
            key: writerKey,
            iv: nonce,
            additionalData: additionalData,
            inoutToEncrypt: plaintextRecord,
            outAeadTag: sliceForTag
        );
        if(result.isError)
        {
            result.changeErrorType(TlsError.alertBadRecordMac);
            return result.wrapError("when encrypting plaintext record");
        }

        return Result.noError;
    }

    /++++ For deriveEarlySecrets & deriveFinalSecrets ++++/

    private Result deriveHandshakeSecrets(
        scope const(ubyte)[] clientHello_serverHello_transcriptHash,
        scope const(ubyte)[] sharedSecret,
    ) @safe @nogc nothrow
    {
        ubyte[HASH_SIZE] salt;
        ubyte[HASH_SIZE] psk;
        ubyte[HASH_SIZE] zeroes;

        //              0
        //              |
        //              v
        //    PSK ->  HKDF-Extract = Early Secret
        ubyte[HASH_SIZE] earlySecret;
        auto result = this._hkdf.extract(psk, salt, earlySecret);
        if(result.isError)
            return result;

        //         Early Secret
        //              |
        //              v
        // Derive-Secret(., "derived", "")
        const emptySha = ShaDigestT().finish();
        result = tlsHkdfExpandLabel(salt, "derived", emptySha, earlySecret, this._hkdf);
        if(result.isError)
            return result;
        earlySecret[] = 0;

        //                ^^ Derived ^^
        //                      |
        //                      v
        // (EC)DHE -> HKDF-Extract = Handshake Secret
        ubyte[HASH_SIZE] handshakeSecret;
        result = this._hkdf.extract(sharedSecret, salt, handshakeSecret);
        if(result.isError)
            return result;

        psk = clientHello_serverHello_transcriptHash;
        // --> Derive-Secret(Handshake Secret, "c hs traffic", ClientHello...ServerHello) = client_handshake_traffic_secret
            result = tlsHkdfExpandLabel(
                this._clientTrafficSecret, 
                "c hs traffic", 
                psk, 
                handshakeSecret,
                this._hkdf
            );
            if(result.isError)
                return result;

        // --> Derive-Secret(Handshake Secret, "s hs traffic", ClientHello...ServerHello) = server_handshake_traffic_secret
            result = tlsHkdfExpandLabel(
                this._serverTrafficSecret, 
                "s hs traffic", 
                psk, 
                handshakeSecret,
                this._hkdf
            );
            if(result.isError)
                return result;

        //       Handshake Secret
        //              |
        //              v
        // Derive-Secret(., "derived", "")
        result = tlsHkdfExpandLabel(earlySecret, "derived", emptySha, handshakeSecret, this._hkdf); // NOTE: reusing the earlySecret buffer
        if(result.isError)
            return result;
        handshakeSecret[] = 0;

        //            ^^ Derived ^^
        //                  |
        //                  v
        // 0 -> HKDF-Extract = Master Secret
        result = this._hkdf.extract(zeroes, earlySecret, this._masterSecret);
        if(result.isError)
            return result;

        return Result.noError;
    }

    private Result deriveApplicationSecrets(
        scope const(ubyte)[] finalTranscriptHash,
    ) @nogc nothrow
    {
        //                            Master Secret
        //                                  |
        //                                  v
        // Derive-Secret(., "c ap traffic", ClientHello...server Finished)
        auto result = tlsHkdfExpandLabel(this._clientTrafficSecret, "c ap traffic", finalTranscriptHash, this._masterSecret, this._hkdf); // @suppress(dscanner.style.long_line)
        if(result.isError)
            return result;

        //                            Master Secret
        //                                  |
        //                                  v
        // Derive-Secret(., "s ap traffic", ClientHello...server Finished)
        result = tlsHkdfExpandLabel(this._serverTrafficSecret, "s ap traffic", finalTranscriptHash, this._masterSecret, this._hkdf); // @suppress(dscanner.style.long_line)
        if(result.isError)
            return result;

        this._masterSecret[] = 0;
        return Result.noError;
    }

    private Result deriveTrafficKeys() @nogc nothrow
    {
        auto result = tlsHkdfExpandLabel(this._serverKey[], "key", null, this._serverTrafficSecret[], this._hkdf);
        if(result.isError)
            return result;

        result = tlsHkdfExpandLabel(this._serverIv[], "iv", null, this._serverTrafficSecret[], this._hkdf);
        if(result.isError)
            return result;
        
        result = tlsHkdfExpandLabel(this._clientKey[], "key", null, this._clientTrafficSecret[], this._hkdf);
        if(result.isError)
            return result;

        result = tlsHkdfExpandLabel(this._clientIv[], "iv", null, this._clientTrafficSecret[], this._hkdf);
        if(result.isError)
            return result;

        this._sequenceWriteNumber = 0;
        this._sequenceReadNumber = 0;
        return Result.noError;
    }
}

package alias EncryptionProvider_TLS_CHACHA20_POLY1305_SHA256 = EncryptionProvider!(
    OpenSslCipher.Algorithm.chacha20_poly1305,
    OpenSslMessageDigest.Algorithm.sha256,
    SHA256,
    12,
    16,
);

private static immutable HKDF_EXPAND_LABEL_PREFIX = "tls13 ";

private Result tlsHkdfExpandLabel(
    scope ubyte[]           outKey,
    scope const(char)[]     label,
    scope const(ubyte)[]    context,
    scope const(ubyte)[]    masterKey,
    scope ref OpenSslHkdf   hkdf,
) @safe @nogc nothrow
in(outKey.length <= ushort.max, "outKey is too large")
in(label.length >= 1, "label must not be empty")
in(label.length <= (255 - HKDF_EXPAND_LABEL_PREFIX.length), "label is too large")
in(context.length <= 255, "context is too large")
{
    import juptune.data : MemoryWriter;

    ubyte[1024] buffer;
    auto writer = MemoryWriter(buffer[]);

    bool success;
    success = writer.putU16BE(cast(ushort)outKey.length);
    success = writer.putU8(cast(ubyte)(HKDF_EXPAND_LABEL_PREFIX.length + label.length)) && success;
    success = writer.tryBytes(cast(const(ubyte)[])HKDF_EXPAND_LABEL_PREFIX) && success;
    success = writer.tryBytes(cast(const(ubyte)[])label) && success;
    success = writer.putU8(cast(ubyte)context.length) && success;
    if(context.length > 0)
        success = writer.tryBytes(context) && success;
    assert(success, "bug: success shouldn't be able to be false here?");

    auto hkdfLabel = writer.usedBuffer;
    return hkdf.expand(masterKey, hkdfLabel, outKey);
}