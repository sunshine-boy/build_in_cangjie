// TlsCryptoParameters.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsCryptoParameters
// 模块: bouncycastle::tls::crypto

use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::TlsContext

class for {

    public func getSecurityParametersConnection(): SecurityParameters {
    return context.getSecurityParametersConnection()
    }

    public func getSecurityParametersHandshake(): SecurityParameters {
    return context.getSecurityParametersHandshake()
    }

    public func getClientVersion(): ProtocolVersion {
    return context.getClientVersion()
    }

    public func getRSAPreMasterSecretVersion(): ProtocolVersion {
    return context.getRSAPreMasterSecretVersion()
    }

    public func getServerVersion(): ProtocolVersion {
    return context.getServerVersion()
    }

    public func isServer(): Bool {
    return context.isServer()
    }

    public func getNonceGenerator(): TlsNonceGenerator {
    return context.getNonceGenerator()
    }

}