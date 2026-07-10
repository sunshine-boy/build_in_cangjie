// DefaultTlsKeyExchangeFactory.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsKeyExchangeFactory
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsECConfig
use std::io

class DefaultTlsKeyExchangeFactory {

    public func createDHKeyExchange(keyExchange: Int64): TlsKeyExchange {
    return TlsDHKeyExchange(keyExchange)
    }

    public func createDHanonKeyExchangeClient(keyExchange: Int64, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    return TlsDHanonKeyExchange(keyExchange, dhGroupVerifier)
    }

    public func createDHanonKeyExchangeServer(keyExchange: Int64, dhConfig: TlsDHConfig): TlsKeyExchange {
    return TlsDHanonKeyExchange(keyExchange, dhConfig)
    }

    public func createDHEKeyExchangeClient(keyExchange: Int64, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    return TlsDHEKeyExchange(keyExchange, dhGroupVerifier)
    }

    public func createDHEKeyExchangeServer(keyExchange: Int64, dhConfig: TlsDHConfig): TlsKeyExchange {
    return TlsDHEKeyExchange(keyExchange, dhConfig)
    }

    public func createECDHKeyExchange(keyExchange: Int64): TlsKeyExchange {
    return TlsECDHKeyExchange(keyExchange)
    }

    public func createECDHanonKeyExchangeClient(keyExchange: Int64): TlsKeyExchange {
    return TlsECDHanonKeyExchange(keyExchange)
    }

    public func createECDHanonKeyExchangeServer(keyExchange: Int64, ecConfig: TlsECConfig): TlsKeyExchange {
    return TlsECDHanonKeyExchange(keyExchange, ecConfig)
    }

    public func createECDHEKeyExchangeClient(keyExchange: Int64): TlsKeyExchange {
    return TlsECDHEKeyExchange(keyExchange)
    }

    public func createECDHEKeyExchangeServer(keyExchange: Int64, ecConfig: TlsECConfig): TlsKeyExchange {
    return TlsECDHEKeyExchange(keyExchange, ecConfig)
    }

    public func createPSKKeyExchangeClient(keyExchange: Int64, pskIdentity: TlsPSKIdentity, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    return TlsPSKKeyExchange(keyExchange, pskIdentity, dhGroupVerifier)
    }

    public func createPSKKeyExchangeServer(keyExchange: Int64, pskIdentityManager: TlsPSKIdentityManager, dhConfig: TlsDHConfig, ecConfig: TlsECConfig): TlsKeyExchange {
    return TlsPSKKeyExchange(keyExchange, pskIdentityManager, dhConfig, ecConfig)
    }

    public func createRSAKeyExchange(keyExchange: Int64): TlsKeyExchange {
    return TlsRSAKeyExchange(keyExchange)
    }

    public func createSRPKeyExchangeClient(keyExchange: Int64, srpIdentity: TlsSRPIdentity, srpConfigVerifier: TlsSRPConfigVerifier): TlsKeyExchange {
    return TlsSRPKeyExchange(keyExchange, srpIdentity, srpConfigVerifier)
    }

    public func createSRPKeyExchangeServer(keyExchange: Int64, loginParameters: TlsSRPLoginParameters): TlsKeyExchange {
    return TlsSRPKeyExchange(keyExchange, loginParameters)
    }

}