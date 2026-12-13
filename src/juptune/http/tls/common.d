/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.http.tls.common;

import juptune.core.util : StateMachineTypes;

enum TlsError
{
    none,

    /++ General I/O errors ++/
    dataExceedsBuffer,
    peerTooSlow,
    eof,
    tooManyBytes,

    /++ Protocol constraint errors ++/
    exactValueConstraintFailed,
    exactLengthConstraintFailed,
    lengthRangeConstraintFailed,

    /++ Encryption related errors ++/
    unknownCipherSuite,
    unsupportedAlgorithm,
    verificationFailed,

    /++ Other errors ++/
    invalidAlert,

    /++ Protocol alerts ++/
    alertCloseNotify,
    alertUnexpectedMessage,
    alertBadRecordMac,
    alertRecordOverflow,
    alertHandshakeFailure,
    alertBadCertificate,
    alertUnsupportedCertificate,
    alertCertificateRevoked,
    alertCertificateExpired,
    alertCertificateUnknown,
    alertIllegalParameter,
    alertUnknownCa,
    alertAccessDenied,
    alertDecodeError,
    alertDecryptError,
    alertProtocolVersion,
    alertInsufficientSecurity,
    alertInternalError,
    alertInappropriateFallback,
    alertUserCanceled,
    alertMissingExtension,
    alertUnsupportedExtension,
    alertUnrecognizedName,
    alertBadCertificateStatusResponse,
    alertUnknownPskIdentity,
    alertCertificateRequired,
    alertNoApplicationProtocol,
    alertGeneric,
}

struct TlsConfig
{
    import core.time : Duration;

    Duration writeTimeout = Duration.zero; /// The default timeout for writing data
    Duration readTimeout = Duration.zero; /// The default timeout for reading data

    bool alwaysTimeout = true; /// Whether the generic driver interface should _always_ timeout, even when Duration.zero is passed into it.

    ubyte maxFragmentReadAttempts = ubyte.max; /// How many attempts are made to fully read in a record's fragment data before an error is thrown

    bool dumpCerts = false; /// A debug-oriented flag to dump any certs encountered. Mainly for internal use. Look for stuff under /tmp/juptune for raw DER bytes of certs in the cert chain.

    @safe @nogc nothrow pure:

    TlsConfig withReadTimeout(Duration v) { this.readTimeout = v; return this; }
    TlsConfig withWriteTimeout(Duration v) { this.writeTimeout = v; return this; }
    TlsConfig withMaxFragmentReadAttempts(ubyte v) { this.maxFragmentReadAttempts = v; return this; }
    TlsConfig withAlwaysTimeout(bool v) { this.alwaysTimeout = v; return this; }
    TlsConfig withDumpCerts(bool v) { this.dumpCerts = v; return this; }
}

package:

private alias Machine = StateMachineTypes!(State, void*);
alias TlsStateMachine = Machine.Static!([
    Machine.Transition(State.waitingToStart,                State.startClientHello),
    Machine.Transition(State.startClientHello,              State.writeClientHelloExtensions),
    Machine.Transition(State.writeClientHelloExtensions,    State.readServerHello),
    Machine.Transition(State.readServerHello,               State.readEncryptedServerHello),
    Machine.Transition(State.readEncryptedServerHello,      State.writeClientChangeCipherSpec),
    Machine.Transition(State.writeClientChangeCipherSpec,   State.applicationData),
    Machine.Transition(State.applicationData,               State.alertOrClosed),
]);

enum State
{
    FAILSAFE,
    waitingToStart,
    
    // Client states
    startClientHello,
    writeClientHelloExtensions,
    readServerHello,
    readEncryptedServerHello,
    writeClientChangeCipherSpec,

    // Common states
    applicationData,

    // Special states
    alertOrClosed,
}

struct EncryptionContext
{
    import std.digest.sha : SHA256;

    import juptune.core.util                : Result;
    import juptune.crypto2.openssl.wrapper  : OpenSslKeyExchange;
    import juptune.http.tls.models          : TlsHandshake, TlsExtension;
    import juptune.http.tls.encryption      : SomeEncryptionProvider;

    SHA256 transcript;
    TlsHandshake.CipherSuite cipherSuite;
    TlsExtension.NamedGroup namedGroup;
    SomeEncryptionProvider encryption;
    
    // Since we have to generate a keyshare extension client side before we know which algorithm the server selects,
    // we have to generate a client share for both of our main key exchanges, and then dynamically select which one to use later.
    OpenSslKeyExchange keyExchange_x25519;
    OpenSslKeyExchange keyExchange_x25519_mlkem768;
    ubyte[OpenSslKeyExchange.MAX_SHARED_SECRET_SIZE] keyExchangeSharedSecretBuffer;
    const(ubyte)[] keyExchangeSharedSecret; // (Slice of keyExchangeSharedSecretBuffer)
}

uint bytesRequiredForLength(const size_t maxSize) @safe @nogc nothrow pure
{
    import juptune.http.tls.models : UINT24_MAX;
    if(maxSize <= ubyte.max)
        return 1;
    else if(maxSize <= ushort.max)
        return 2;
    else if(maxSize <= UINT24_MAX)
        return 3;
    else if(maxSize <= uint.max)
        return 4;
    else if(maxSize <= ulong.max)
        return 8;
    assert(false);
}

size_t enumIndexOf(EnumT)(EnumT value) @safe @nogc nothrow pure
{
    import std.traits : EnumMembers;

    switch(value)
    {
        static foreach(i, Member; EnumMembers!EnumT)
        static if(Member.stringof != "MAX" && Member.stringof != "FAILSAFE")
        {
            case Member: return i;
        }

        default: return -1;
    }
}

