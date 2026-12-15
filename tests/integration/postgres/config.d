module config;

import core.time : seconds;

import juptune.core.util : resultAssert, resultEnforce;
import juptune.data.x509 : X509CertificateStore;
import juptune.event : IpAddress;
import juptune.postgres.protocol : PostgresProtocol, PostgresConnectInfo, PostgresTlsMode, PostgresProtocolConfig;
import juptune.postgres.client : PostgresClient;

__gshared POSTGRES_USER = "user";
__gshared POSTGRES_PASSWORD = "password";
__gshared IpAddress POSTGRES_HOST;

shared static this()
{
    import std.conv    : to;
    import std.process : environment;

    import juptune.event : EventLoop, EventLoopConfig;

    static string host;

          host = environment.get("JUPTUNE_POSTGRES_HOST", "127.0.0.1");
    const port = environment.get("JUPTUNE_POSTGRES_PORT", "10000").to!ushort;

    const couldParse = !IpAddress.parse(POSTGRES_HOST, host, defaultPort: port).isError;
    if(!couldParse)
    {
        auto loop = EventLoop(EventLoopConfig());
        loop.execGC(() nothrow {
            import juptune.dns : dnsLookupIp;
            dnsLookupIp(host, POSTGRES_HOST).resultAssert;
        });
    }

    POSTGRES_USER     = environment.get("JUPTUNE_POSTGRES_USER", "user");
    POSTGRES_PASSWORD = environment.get("JUPTUNE_POSTGRES_PASSWORD", "password");
}

PostgresProtocol connectToPsqlProtocol()
{
    // NRVO kicks in so this is allowed to be returned, despite being non-copyable.
    auto psql = PostgresProtocol(PostgresProtocolConfig(
        writeTimeout: 5.seconds,
        readTimeout: 5.seconds,
    ));
    psql.connect(POSTGRES_HOST, PostgresConnectInfo(
        user: POSTGRES_USER,
        plaintextPassword: POSTGRES_PASSWORD,
        tlsMode: PostgresTlsMode.ifPossible,
        x509Policy: X509CertificateStore.SecurityPolicy().withAllowSelfSignedChain(true),
    )).resultEnforce;

    return psql;
}

PostgresClient connectToPsqlClient()
{
    // NRVO kicks in so this is allowed to be returned, despite being non-copyable.
    auto psql = PostgresClient(PostgresProtocolConfig(
        writeTimeout: 5.seconds,
        readTimeout: 5.seconds,
    ));
    psql.connect(POSTGRES_HOST, PostgresConnectInfo(
        user: POSTGRES_USER,
        plaintextPassword: POSTGRES_PASSWORD,
        tlsMode: PostgresTlsMode.ifPossible,
        x509Policy: X509CertificateStore.SecurityPolicy().withAllowSelfSignedChain(true),
    )).resultEnforce;

    return psql;
}