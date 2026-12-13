/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.http.tls.client_messages;

import juptune.core.ds     : Array;
import juptune.core.util   : Result;
import juptune.data.buffer : MemoryWriter, MemoryReader;
import juptune.data.x509   : X509CertificateStore, X509Certificate;

import juptune.http.tls.common, juptune.http.tls.models, juptune.http.tls.encode, juptune.http.tls.decode; // Intentionally everything

package:

/++ ClientHello + Extensions ++/

static immutable ubyte[] TLS_LEGACY_COMPRESSION_METHODS_RAW = [0x00]; // null

static immutable ubyte[] TLS_CLIENTHELLO_INITIAL_EXTENSION_RAW = [
    // Since some stuff isn't really configurable by the user, they're embedded here.

    // TlsExtension
    0, 43, // Type of supported_versions
    0x00, 0x03, // Length of 3
        // SupportedVersionsClientHello
        0x02, // Length of 2
        0x03, 0x04, // Version of TLS 1.3

    // TlsExtension
    0, 10, // Type of supported_groups
    0x00, 0x04, // Length of 4
        // SupportedGroups
        0x00, 0x02, // Length of 2
        0x00, 0x1D, // NamedGroup.x25519
];

static immutable ubyte[] TLS_SUPPORTED_CIPHER_SUITES_RAW = TlsHandshake.CipherSuite.TLS_CHACHA20_POLY1305_SHA256.idup;

Result putClientHello(
    scope ref MemoryWriter buffer,
    scope ref TlsStateMachine state,
    scope Result delegate() @nogc nothrow putExtensions,
) @nogc nothrow
in(state.mustBeIn(State.waitingToStart))
{
    import juptune.crypto2.rng : cryptoFillBuffer;

    state.mustTransition!(State.waitingToStart, State.startClientHello);

    // Setup TlsHandshake header
    
    auto success = buffer.putU8(TlsHandshake.Type.clientHello);
    if(!success)
        return Result.make(TlsError.dataExceedsBuffer, "ran out of buffer space when writing TlsHandshake.messageType");

    CanaryLength!(TlsHandshake.length) handshakeLength;
    auto result = handshakeLength.putTemporaryLength(buffer);
    if(result.isError)
        return result;

    // Encode the main body of ClientHello + some static extention bytes
    
    ubyte[32] handshakeRandom;
    cryptoFillBuffer(handshakeRandom, usePrivateSeed: false);

    TlsHandshake.ClientHello clientHello;
    clientHello.legacyVersion = TLS_VERSION_12;
    clientHello.random = handshakeRandom;
    clientHello.cipherSuites = TLS_SUPPORTED_CIPHER_SUITES_RAW;
    clientHello.legacyCompressionMethods = TLS_LEGACY_COMPRESSION_METHODS_RAW;
    clientHello.extensions = TLS_CLIENTHELLO_INITIAL_EXTENSION_RAW;

    result = autoEncode!"ClientHello"(buffer, clientHello);
    if(result.isError)
        return result;

    // Take more explicit control over the extensions field's length, and let the caller place any extra extensions
    
    auto writerForExtensionsLength = MemoryWriter(
        buffer.buffer, 
        buffer.cursor 
            - TLS_CLIENTHELLO_INITIAL_EXTENSION_RAW.length 
            - bytesRequiredForLength(ushort.max)
    ); // CanaryLength works off of the current cursor for a MemoryWriter, so we have to create a temporary MemoryWriter with its cursor in the right position.

    CanaryLength!(TlsHandshake.ClientHello.extensions) extensionsLength;
    result = extensionsLength.putTemporaryLength(writerForExtensionsLength);
    if(result.isError)
        return result;

    state.mustTransition!(State.startClientHello, State.writeClientHelloExtensions);
    result = putExtensions();
    if(result.isError)
        return result;
    state.mustTransition!(State.writeClientHelloExtensions, State.readServerHello);

    // Resolve lengths

    extensionsLength.putActualLength(buffer);
    handshakeLength.putActualLength(buffer);

    return Result.noError;
}

Result putServerNameIndicatorExtension(
    scope ref MemoryWriter buffer,
    scope ref TlsStateMachine state,
    scope const(char)[] serverName,
) @nogc nothrow
in(state.mustBeIn(State.writeClientHelloExtensions))
{
    return putExtension(buffer, TlsExtension.Type.serverName, (){
        CanaryLength!(TlsExtension.ServerNameList.severNameList) length;
        auto result = length.putTemporaryLength(buffer);
        if(result.isError)
            return result;

        TlsExtension.ServerName name;
        name.nameType = TlsExtension.ServerName.NameType.host_name;
        name.hostName = cast(ubyte[])serverName;
        
        result = autoEncode!"TlsExtension.ServerName"(buffer, name);
        if(result.isError)
            return result;

        length.putActualLength(buffer);
        return Result.noError;
    });
}

Result putKeyShareExtension(
    scope ref MemoryWriter buffer,
    scope ref TlsStateMachine state,
    scope ref EncryptionContext encryption,
) @nogc nothrow
in(state.mustBeIn(State.writeClientHelloExtensions))
{
    import juptune.crypto2.openssl.wrapper : OpenSslKeyExchange;

    return putExtension(buffer, TlsExtension.Type.keyShare, (){
        CanaryLength!(TlsExtension.KeyShareClientHello.clientShares) length;
        auto result = length.putTemporaryLength(buffer);
        if(result.isError)
            return result;

        // Most favourable option: X25519-ML-KEM-768
        // result = OpenSslKeyExchange.startWithNewPrivateKeyAsClient(
        //     OpenSslKeyExchange.Algorithm.x25519MlKem768,
        //     encryption.keyExchange_x25519_mlkem768,
        // );
        // if(result.isError)
        //     return result;

        // result = encryption.keyExchange_x25519_mlkem768.withOurClientShare(
        //     (scope clientShare) @trusted @nogc nothrow {
        //         TlsExtension.KeyShareEntry entry;
        //         entry.group = TlsExtension.NamedGroup.X25519MLKEM768;
        //         entry.keyExchange = clientShare;
                
        //         return autoEncode!"TlsExtension.KeyShareEntry"(buffer, entry);
        //     }
        // );
        // if(result.isError)
        //     return result;

        // Least favourable option: X25519
        result = OpenSslKeyExchange.startWithNewPrivateKeyAsClient(
            OpenSslKeyExchange.Algorithm.x25519,
            encryption.keyExchange_x25519,
        );
        if(result.isError)
            return result;

        result = encryption.keyExchange_x25519.withOurClientShare(
            (scope clientShare) @trusted @nogc nothrow {
                TlsExtension.KeyShareEntry entry;
                entry.group = TlsExtension.NamedGroup.x25519;
                entry.keyExchange = clientShare;
                
                return autoEncode!"TlsExtension.KeyShareEntry"(buffer, entry);
            }
        );
        if(result.isError)
            return result;

        length.putActualLength(buffer);
        return Result.noError;
    });
}

Result putSignatureAlgorithmsExtension(
    scope ref MemoryWriter buffer,
    scope ref TlsStateMachine state,
) @nogc nothrow
in(state.mustBeIn(State.writeClientHelloExtensions))
{
    return putExtension(buffer, TlsExtension.Type.signatureAlgorithms, (){
        CanaryLength!(TlsExtension.SignatureSchemeList.supportedSignatureAlgorithms) length;
        auto result = length.putTemporaryLength(buffer);
        if(result.isError)
            return result;

        static foreach(scheme; TlsHandshake.SUPPORTED_SIGNATURE_SCHEMES)
        {{
            auto success = buffer.putU16BE(scheme);
            if(!success)
                return Result.make(TlsError.dataExceedsBuffer, "ran out of staging buffer space when writing SignatureSchemeList entry"); // @suppress(dscanner.style.long_line)
        }}

        length.putActualLength(buffer);
        return Result.noError;
    });
}

private Result putExtension(
    scope ref MemoryWriter buffer,
    TlsExtension.Type type,
    scope Result delegate() @nogc nothrow putBody,
) @nogc nothrow
{
    auto success = buffer.putU16BE(type);
    if(!success)
        return Result.make(TlsError.dataExceedsBuffer, "ran out of buffer space when writing TlsExtension.type");

    CanaryLength!(TlsExtension.extensionData) dataLength;
    auto result = dataLength.putTemporaryLength(buffer);
    if(result.isError)
        return result;

    result = putBody();
    if(result.isError)
        return result;

    dataLength.putActualLength(buffer);
    return Result.noError;
}

/++ ServerHello & extensions ++/

Result readServerHello(
    scope ref MemoryReader reader,
    scope ref TlsStateMachine state,
    scope ref EncryptionContext encryptContext,
) @nogc nothrow
in(state.mustBeIn(State.readServerHello))
{
    import juptune.http.tls.encryption : EncryptionProvider_TLS_CHACHA20_POLY1305_SHA256;

    // NOTE: fetchPlaintextHandshakeRecordIntoStaging should have read the entire unencrypted ServerHello into memory,
    //       so if we run out of bytes then that's a peer issue, not a "we haven't read a fragmented record" issue.

    TlsHandshake.ServerHello hello;
    auto result = autoDecode!"ServerHello"(reader, hello);
    if(result.isError)
        return result;

    // Check random for specific values
    if(hello.random == TlsHandshake.ServerHello.HelloRetryRequestRandom)
        assert(false, "TODO:");
    else if(
        hello.random[$-8..$] == TlsHandshake.ServerHello.Tls11Random
        || hello.random[$-8..$] == TlsHandshake.ServerHello.Tls12Random
    )
    {
        return Result.make(TlsError.alertIllegalParameter, "server attempted to negotiate TLS 1.2 or below during handshake"); // @suppress(dscanner.style.long_line)
    }

    // Handle extensions
    bool foundKeyShare = false;
    bool foundSupportedVersions = false;
    result = readExtensions(TlsHandshake.Type.serverHello, hello.extensions, (TlsExtension ext){
        switch(ext.type) with(TlsExtension.Type)
        {
            case keyShare:
                foundKeyShare = true;

                const data = ext.data.keyShare.getValue!(TlsExtension.KeyShareServerHello).serverShare;
                encryptContext.namedGroup = data.group;

                switch(data.group) with(TlsExtension.NamedGroup)
                {
                    case x25519:
                        auto result = encryptContext.keyExchange_x25519.withSecretFromTheirServerShare(
                            serverShare: data.keyExchange,
                            callback: (scope const sharedSecret) @safe @nogc nothrow {
                                encryptContext.keyExchangeSharedSecretBuffer[0..sharedSecret.length] = sharedSecret;
                                encryptContext.keyExchangeSharedSecret = encryptContext.keyExchangeSharedSecretBuffer[0..sharedSecret.length]; // @suppress(dscanner.style.long_line)
                                return Result.noError;
                            }
                        );
                        if(result.isError)
                            return result;
                        break;

                    case X25519MLKEM768:
                        auto result = encryptContext.keyExchange_x25519_mlkem768.withSecretFromTheirServerShare(
                            serverShare: data.keyExchange,
                            callback: (scope const sharedSecret) @safe @nogc nothrow {
                                encryptContext.keyExchangeSharedSecretBuffer[0..sharedSecret.length] = sharedSecret;
                                encryptContext.keyExchangeSharedSecret = encryptContext.keyExchangeSharedSecretBuffer[0..sharedSecret.length]; // @suppress(dscanner.style.long_line)
                                return Result.noError;
                            }
                        );
                        if(result.isError)
                            return result;
                        break;

                    default:
                        return Result.make(TlsError.alertIllegalParameter, "ServerHello's key_share didn't select for x25519 or X25519MLKEM768"); // @suppress(dscanner.style.long_line)
                }

                break;

            case supportedVersions:
                foundSupportedVersions = true;

                const data = ext.data.supportedVersions.getValue!(TlsExtension.SupportedVersionsServerHello);
                if(data.selectedVersion != TLS_VERSION_13)
                    return Result.make(TlsError.alertIllegalParameter, "ServerHello's supported_versions extension is not 0x0304 (TLS 1.3)"); // @suppress(dscanner.style.long_line)
                break;

            default: break;
        }
        return Result.noError;
    }).wrapError("when reading ServerHello extensions:");

    if(result.isError)
        return result;
    if(!foundKeyShare)
        return Result.make(TlsError.alertMissingExtension, "ServerHello is missing the key_share extension");
    if(!foundSupportedVersions)
        return Result.make(TlsError.alertMissingExtension, "ServerHello is missing the supported_versions extension"); // @suppress(dscanner.style.long_line)

    // Setup encryption context
    encryptContext.cipherSuite = hello.cipherSuite;
    with(TlsHandshake.CipherSuite)
    {
        if(encryptContext.cipherSuite == TLS_CHACHA20_POLY1305_SHA256)
            encryptContext.encryption = EncryptionProvider_TLS_CHACHA20_POLY1305_SHA256(_: true);
        else        
            return Result.make(TlsError.alertIllegalParameter, "ServerHello cipher suite is not compatible with our provided list of cipher suites"); // @suppress(dscanner.style.long_line)
    }

    state.mustTransition!(State.readServerHello, State.readEncryptedServerHello);
    return Result.noError;
}

private Result readExtensions(
    TlsHandshake.Type messageType,
    scope const(ubyte)[] rawExtensions, 
    scope Result delegate(TlsExtension) @nogc nothrow handler,
) @nogc nothrow
{
    auto reader = MemoryReader(rawExtensions);
    long typeMask;

    while(reader.bytesLeft > 0)
    {
        ushort type;
        ushort dataLength;

        auto success = reader.readU16BE(type);
        if(!success)
            return Result.make(TlsError.eof, "ran out of bytes when reading extension type");
        success = reader.readU16BE(dataLength);
        if(!success)
            return Result.make(TlsError.eof, "ran out of bytes when reading extension data length");

        const(ubyte)[] data;
        success = reader.readBytes(dataLength, data);
        if(!success)
            return Result.make(TlsError.eof, "ran out of bytes when reading extension data");

        const typeIndex = 1 << enumIndexOf(cast(TlsExtension.Type)type);
        if(typeIndex != -1)
        {
            if((typeMask & typeIndex) != 0)
                return Result.make(TlsError.alertUnexpectedMessage, "message contains a duplicate extension - this is not allowed"); // @suppress(dscanner.style.long_line)
            typeMask |= typeIndex;
        }

        TlsExtension tlsExt;
        tlsExt.type = cast(TlsExtension.Type)type;
        tlsExt.extensionData = data;

        auto extResult = Result.noError;
        ExtensionT autoDecodeExt(ExtensionT)()
        {
            import std.traits : getUDAs;

            alias AllowedUdas = getUDAs!(ExtensionT, OnlyForHandshakeType);
            bool allowed = false;
            static foreach(Allowed; AllowedUdas)
            {
                if(messageType == Allowed.type)
                    allowed = true;
            }
            if(!allowed)
            {
                extResult = Result.make(TlsError.alertIllegalParameter, "extension "~ExtensionT.stringof~" is not allowed to appear under the current handshake message type"); // @suppress(dscanner.style.long_line)
                return ExtensionT.init;
            }

            auto dataReader = MemoryReader(data);

            ExtensionT ext;
            auto result = autoDecode!(ExtensionT.stringof)(dataReader, ext);
            if(result.isError)
            {
                extResult = result;
                return ExtensionT.init;
            }

            if(dataReader.bytesLeft != 0)
            {
                extResult = Result.make(TlsError.tooManyBytes, "not all bytes were read - malformed extension?");
                return ExtensionT.init;
            }
            return ext;
        }

        switch(type) with(TlsExtension.Type)
        {
            case FAILSAFE: assert(false, "bug: FAILSAFE");
            
            case keyShare:
                tlsExt.data.keyShare = TlsExtension.KeyShare();
                tlsExt.data.keyShare.set(messageType, autoDecodeExt!(TlsExtension.KeyShareServerHello));
                break;

            case supportedVersions:
                tlsExt.data.supportedVersions = TlsExtension.SupportedVersions();
                tlsExt.data.supportedVersions.set(messageType, autoDecodeExt!(TlsExtension.SupportedVersionsServerHello)); // @suppress(dscanner.style.long_line)
                break;
            
            case serverName:
                // Servers are allowed to send an empty serverName response to us if they end up using SNI.
                // It's optional and informational.
                autoDecodeExt!(TlsExtension.EmptyExtensionData);
                break;

            case maxFragmentLength: assert(false, "TODO: Implement maxFragmentLength");
            case statusRequest: assert(false, "TODO: Implement statusRequest");
            case supportedGroups: assert(false, "TODO: Implement supportedGroups");
            case signatureAlgorithms: assert(false, "TODO: Implement signatureAlgorithms");
            case useSrtp: assert(false, "TODO: Implement useSrtp");
            case heartbeat: assert(false, "TODO: Implement heartbeat");
            case applicationLayerProtocolNegotiation: assert(false, "TODO: Implement applicationLayerProtocolNegotiation");
            case signedCertificateTimestampt: assert(false, "TODO: Implement signedCertificateTimestampt");
            case clientCertificateType: assert(false, "TODO: Implement clientCertificateType");
            case serverCertificateType: assert(false, "TODO: Implement serverCertificateType");
            case padding: assert(false, "TODO: Implement padding");
            case RESERVED40: assert(false, "TODO: Implement RESERVED40");
            case preSharedKey: assert(false, "TODO: Implement preSharedKey");
            case earlyData: assert(false, "TODO: Implement earlyData");
            case cookie: assert(false, "TODO: Implement cookie");
            case pskKeyExchangeModes: assert(false, "TODO: Implement pskKeyExchangeModes");
            case RESERVED46: assert(false, "TODO: Implement RESERVED46");
            case certificateAuthorities: assert(false, "TODO: Implement certificateAuthorities");
            case oidFilters: assert(false, "TODO: Implement oidFilters");
            case postHandshakeAuth: assert(false, "TODO: Implement postHandshakeAuth");
            case signatureAlgorithmsCert: assert(false, "TODO: Implement signatureAlgorithmsCert");
            
            default: continue; // TODO: Maybe I should pass unknown extensions through still?
        }

        if(extResult.isError)
            return extResult;

        auto result = handler(tlsExt);
        if(result.isError)
            return result;
    }
    
    assert(reader.bytesLeft == 0, "bug: not all bytes were read, and no error was produced?");
    return Result.noError;
}

/++ Encrypted ServerHello ++/

Result handleEncryptedExtensions(
    scope const(ubyte)[] rawExtensionArray,
    scope ref TlsStateMachine state,
) @nogc nothrow
in(state.mustBeIn(State.readEncryptedServerHello))
{
    auto reader = MemoryReader(rawExtensionArray);

    TlsHandshake.EncryptedExtensions extArray;
    auto result = autoDecode!"TlsHandshake.EncryptedExtensions"(reader, extArray);
    if(result.isError)
        return result;

    return readExtensions(
        TlsHandshake.Type.serverHello,
        extArray.extensions,
        (ext){
            return Result.noError;
        }
    );
}

Result handleServerHelloCertificate(
    scope ref MemoryReader reader,
    scope ref TlsStateMachine state,
    scope ref Array!ubyte peerCertBytes, // This gets populated by this function, it's not being read in.
    scope out X509Certificate peerCert,
    scope X509CertificateStore* certStore,
    X509CertificateStore.SecurityPolicy certPolicy,
    bool dumpCerts,
    scope const(char)[] dumpCertsDirName,
) @nogc nothrow
in(state.mustBeIn(State.readEncryptedServerHello))
{
    version(Posix)
    {
        import juptune.core.ds : String;
        String dumpDir;

        if(dumpCerts)
        {
            import core.sys.posix.sys.stat : mkdir, S_IFDIR, S_IRUSR, S_IWUSR, S_IXUSR;

            dumpDir = String("/tmp/juptune/tls-cert-dump/from-server/", dumpCertsDirName);
            mkdir("/tmp/juptune", S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR);
            mkdir("/tmp/juptune/tls-cert-dump", S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR);
            mkdir("/tmp/juptune/tls-cert-dump/from-server", S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR);
            mkdir(dumpDir.slice.ptr, S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR);
        }
    }

    TlsHandshake.Certificate handshakeCert;
    auto result = autoDecode!"TlsHandshake.Certificate"(reader, handshakeCert);
    if(result.isError)
        return result;
    if(reader.bytesLeft > 0)
        return Result.make(TlsError.tooManyBytes, "when decoding Certificate message - not all bytes were read"); // @suppress(dscanner.style.long_line)

    int certCount;
    bool isFirst = true;
    auto entryReader = MemoryReader(handshakeCert.certificateList);
    return certStore.validateChainFromCopyingDerBytes(
        (scope out const(ubyte)[] derBytes, scope out bool keepGoing){
            if(entryReader.bytesLeft == 0)
            {
                keepGoing = false;
                return Result.noError;
            }

            TlsHandshake.Certificate.Entry entry;
            result = autoDecode!"CertificateEntry"(entryReader, entry);
            if(result.isError)
                return result;
            keepGoing = true;
            derBytes = entry.data;

            if(isFirst) // TODO: It's a bit annoying we have to parse the first cert twice - maybe CertificateStore could have a more friendly way of doing this sort of stuff?
            {
                import juptune.asn1.generated.raw.PKIX1Explicit88_1_3_6_1_5_5_7_0_18 : Certificate;
                import juptune.data.x509.asn1convert : x509FromDerBytes;

                isFirst = false;
                peerCertBytes.put(entry.data);

                Certificate _;
                result = x509FromDerBytes(peerCertBytes.slice, _, peerCert);
            }

            version(Posix) if(dumpCerts)
            {
                // TODO: Juptune needs a native file driver
                import juptune.core.ds : String;
                import core.stdc.stdio : fopen, fwrite, fclose;
                
                auto dumpFile = String(dumpDir, "/", certCount, ".der");
                scope filePtr = fopen(dumpFile.slice.ptr, "wt");
                if(filePtr)
                {
                    scope(exit) fclose(filePtr);
                    size_t cursor;
                    while(cursor < entry.data.length)
                    {
                        auto slice = entry.data[cursor..$];
                        cursor += fwrite(slice.ptr, 1, slice.length, filePtr);

                        import std;
                        debug writeln(slice.length, " ", cursor);
                    }
                }
            }

            certCount++;
            return Result.noError;
        },
        certPolicy,
        reverseChain: true
    ).wrapError("when validating cert chain:");
}

Result handleServerHelloCertificateVerify(
    scope ref MemoryReader reader,
    scope ref TlsStateMachine state,
    scope ref X509Certificate peerCert,
    scope const(ubyte)[] transcriptHash,
) @nogc nothrow
in(state.mustBeIn(State.readEncryptedServerHello))
{
    import std.sumtype : match;

    import juptune.core.ds                 : String;
    import juptune.crypto2.openssl.wrapper : OpenSslRsaKey, OpenSslEcKey, OpenSslMessageDigest;
    import juptune.data                    : MemoryWriter, X509PublicKeyAlgorithm;

    TlsHandshake.CertificateVerify verify;
    auto result = autoDecode!"TlsHandshake.CertificateVerify"(reader, verify);
    if(result.isError)
        return result;
    if(reader.bytesLeft > 0)
        return Result.make(TlsError.tooManyBytes, "when decoding CertificateVerify message - not all bytes were read"); // @suppress(dscanner.style.long_line)

    static immutable ubyte[64] SPACES = 0x20;
    static immutable CONTEXT_STRING = "TLS 1.3, server CertificateVerify";
    static immutable ubyte[1] SEPARATOR = 0;

    ubyte[SPACES.length + CONTEXT_STRING.length + SEPARATOR.length + OpenSslMessageDigest.MAX_HASH_SIZE] rawSignatureBuffer; // @suppress(dscanner.style.long_line)
    auto rawSignatureWriter = MemoryWriter(rawSignatureBuffer);
    const couldWriteSignature = rawSignatureWriter.tryBytes(SPACES[])
                                && rawSignatureWriter.tryBytes(cast(ubyte[])CONTEXT_STRING)
                                && rawSignatureWriter.tryBytes(SEPARATOR[])
                                && rawSignatureWriter.tryBytes(transcriptHash);
    assert(couldWriteSignature, "bug: failed to write raw signature when handling CertificateVerify");
    const rawSignature = rawSignatureWriter.usedBuffer;

    Result handleEcdsa(OpenSslEcKey.NamedCurve NamedCurve, OpenSslMessageDigest.Algorithm DigestAlg)()
    {
        // Ensure that the CertificateVerify algorithm is compatible with the peer cert's key
        const certHasEcKey = peerCert.subjectPublicKeyAlgorithm.match!(
            (X509PublicKeyAlgorithm.EcPublicKey _) => true,
            (_) => false
        );
        if(!certHasEcKey)
            return Result.make(TlsError.verificationFailed, "peer's CertificateVerify specifies an ECDSA algorithm, however the peer's cert does not contain an EC key."); // @suppress(dscanner.style.long_line)

        // Decode the key
        OpenSslEcKey publicKey;
        auto result = OpenSslEcKey.fromBigEndianBytes(
            NamedCurve,
            peerCert.subjectPublicKey.bytes,
            privateKeyOrNull: null,
            publicKey,
        );
        if(result.isError)
            return result.wrapError("when decoding peer's EC key:");

        // Load the message digest
        auto digest = OpenSslMessageDigest.g_byAlgorithm[DigestAlg];

        // Perform verification
        bool success;
        result = publicKey.withVerifySignatureContext(
            digest,
            callback: (scope ref verifyContext) @safe @nogc nothrow => verifyContext.verifyComputedHash(
                expectedSignature: verify.signature,
                gotDataToHash:     rawSignature,
                isAMatch:          success
            )
        );

        if(!success)
            return Result.make(TlsError.verificationFailed, "failed to verify ECDSA signature in CertificateVerify");

        return Result.noError;
    }

    Result handleRsa(OpenSslRsaKey.Padding Padding, OpenSslMessageDigest.Algorithm DigestAlg)()
    {
        // NOTE: `rsa_pss_pss_*` expects the key to be `X509PublicKeyAlgorithm.RsaSsaPss` - which would require a dedicated function to support it as it requires a different way of being loaded!
        // NOTE: `rsa_pss_rsae_*` and `rsa_pkcs1_*` expects the key to be `X509PublicKeyAlgorithm.RsaEncryption` - so only those two groups can be used with this function.
        const certHasRsaKey = peerCert.subjectPublicKeyAlgorithm.match!(
            (X509PublicKeyAlgorithm.RsaEncryption _) => true,
            (_) => false
        );
        if(!certHasRsaKey)
            return Result.make(TlsError.verificationFailed, "peer's CertificateVerify specifies an RSA algorithm, however the peer's cert does not contain an RSA key (encoded via rsaEncryption)."); // @suppress(dscanner.style.long_line)

        // Decode the key
        OpenSslRsaKey publicKey;
        auto result = OpenSslRsaKey.fromAsn1RsaPublicKeyBytes(peerCert.subjectPublicKey.bytes, publicKey);
        if(result.isError)
            return result.wrapError("when decoding peer's RSA (rsaEncryption) key:");

        // Load the message digest
        auto digest = OpenSslMessageDigest.g_byAlgorithm[DigestAlg];

        // Perform verification
        bool success;
        result = publicKey.withVerifySignatureContext(
            digest,
            Padding,
            callback: (scope ref verifyContext) @safe @nogc nothrow => verifyContext.verifyComputedHash(
                expectedSignature: verify.signature,
                gotDataToHash:     rawSignature,
                isAMatch:          success
            )
        );

        if(!success)
            return Result.make(TlsError.verificationFailed, "failed to verify RSA signature in CertificateVerify");

        return Result.noError;
    }

    switch(verify.algorithm) with(TlsHandshake.SignatureScheme)
    {
        case ecdsa_secp256r1_sha256:
            return handleEcdsa!(OpenSslEcKey.NamedCurve.secp256r1, OpenSslMessageDigest.Algorithm.sha256).wrapError("for ecdsa_secp256r1_sha256:"); // @suppress(dscanner.style.long_line)
        case ecdsa_secp384r1_sha384:
            return handleEcdsa!(OpenSslEcKey.NamedCurve.secp384r1, OpenSslMessageDigest.Algorithm.sha384).wrapError("for ecdsa_secp384r1_sha384:"); // @suppress(dscanner.style.long_line)
        case ecdsa_secp521r1_sha512:
            return handleEcdsa!(OpenSslEcKey.NamedCurve.secp521r1, OpenSslMessageDigest.Algorithm.sha512).wrapError("for ecdsa_secp521r1_sha512:"); // @suppress(dscanner.style.long_line)

        case rsa_pkcs1_sha256:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1, OpenSslMessageDigest.Algorithm.sha256).wrapError("for rsa_pkcs1_sha256:"); // @suppress(dscanner.style.long_line)
        case rsa_pkcs1_sha384:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1, OpenSslMessageDigest.Algorithm.sha384).wrapError("for rsa_pkcs1_sha384:"); // @suppress(dscanner.style.long_line)
        case rsa_pkcs1_sha512:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1, OpenSslMessageDigest.Algorithm.sha512).wrapError("for rsa_pkcs1_sha512:"); // @suppress(dscanner.style.long_line)

        case rsa_pss_rsae_sha256:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1Pss, OpenSslMessageDigest.Algorithm.sha256).wrapError("for rsa_pss_rsae_sha256:"); // @suppress(dscanner.style.long_line)
        case rsa_pss_rsae_sha384:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1Pss, OpenSslMessageDigest.Algorithm.sha384).wrapError("for rsa_pss_rsae_sha384:"); // @suppress(dscanner.style.long_line)
        case rsa_pss_rsae_sha512:
            return handleRsa!(OpenSslRsaKey.Padding.pkcs1Pss, OpenSslMessageDigest.Algorithm.sha512).wrapError("for rsa_pss_rsae_sha512:"); // @suppress(dscanner.style.long_line)

        default:
            return Result.make(TlsError.unsupportedAlgorithm, "server selected for an unsupported algorithm");
    }

    return Result.noError;
}

Result handleServerHelloFinished(
    scope ref MemoryReader reader,
    scope ref TlsStateMachine state,
    scope ref EncryptionContext encryption,
) @nogc nothrow
in(state.mustBeIn(State.readEncryptedServerHello))
{
    import std.sumtype : match;

    ubyte[64] hashBuffer;
    ubyte[] gotHash;

    auto result = encryption.encryption.match!(
        (scope ref provider) => provider.createFinishedSignature(encryption.transcript, hashBuffer, gotHash, forClient: false) // @suppress(dscanner.style.long_line)
    );
    if(result.isError)
        return result;

    const expectedHash = reader.buffer;
    if(expectedHash != gotHash)
        return Result.make(TlsError.alertDecryptError, "HMAC mismatch when processing ServerHello's Finished");

    state.mustTransition!(State.readEncryptedServerHello, State.writeClientChangeCipherSpec);
    return Result.noError;
}

/++ Outgoing Finished ++/

static immutable ubyte[] CHANGE_CIPHER_SPEC = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

Result writeClientFinished(
    scope ref TlsStateMachine state,
    scope ref EncryptionContext encryption,
    scope Result delegate(TlsPlaintext.ContentType type, scope const(ubyte)[] bytes, bool isForHandshake) @nogc nothrow sendAsCiphertextRecords, // @suppress(dscanner.style.long_line)
) @nogc nothrow
in(state.mustBeIn(State.writeClientChangeCipherSpec))
{
    import std.sumtype : match;

    ubyte[64] hashBuffer;
    ubyte[] gotHash;

    auto result = encryption.encryption.match!(
        (scope ref provider) => provider.createFinishedSignature(encryption.transcript, hashBuffer, gotHash, forClient: true) // @suppress(dscanner.style.long_line)
    );
    if(result.isError)
        return result;

    ubyte[TlsHandshake.HEADER_SIZE + typeof(hashBuffer).length] payload;
    payload[0] = cast(ubyte)TlsHandshake.Type.finished;
    foreach(i, b; gotHash) // (Running into what I think is a compiler codegen bug if I do it the slicey way)
        payload[4 + i] = b;
    
    auto lengthWriter = MemoryWriter(payload[1..4]);
    const success = lengthWriter.putU24BE(cast(uint)gotHash.length);
    assert(success);

    state.mustTransition!(State.writeClientChangeCipherSpec, State.applicationData);
    return sendAsCiphertextRecords(TlsPlaintext.ContentType.handshake, payload[0..4 + gotHash.length], true);
}