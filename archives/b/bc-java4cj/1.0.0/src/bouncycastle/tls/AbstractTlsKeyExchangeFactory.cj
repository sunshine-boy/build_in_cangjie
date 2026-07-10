// AbstractTlsKeyExchangeFactory.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsKeyExchangeFactory
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsECConfig
use std::io

class for {

    public func createDHKeyExchange(keyExchange: Int64): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createDHanonKeyExchangeClient(keyExchange: Int64, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createDHanonKeyExchangeServer(keyExchange: Int64, dhConfig: TlsDHConfig): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createDHEKeyExchangeClient(keyExchange: Int64, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createDHEKeyExchangeServer(keyExchange: Int64, dhConfig: TlsDHConfig): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createECDHKeyExchange(keyExchange: Int64): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createECDHanonKeyExchangeClient(keyExchange: Int64): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createECDHanonKeyExchangeServer(keyExchange: Int64, ecConfig: TlsECConfig): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createECDHEKeyExchangeClient(keyExchange: Int64): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createECDHEKeyExchangeServer(keyExchange: Int64, ecConfig: TlsECConfig): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createPSKKeyExchangeClient(keyExchange: Int64, pskIdentity: TlsPSKIdentity, dhGroupVerifier: TlsDHGroupVerifier): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createPSKKeyExchangeServer(keyExchange: Int64, pskIdentityManager: TlsPSKIdentityManager, dhConfig: TlsDHConfig, ecConfig: TlsECConfig): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createRSAKeyExchange(keyExchange: Int64): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createSRPKeyExchangeClient(keyExchange: Int64, srpIdentity: TlsSRPIdentity, srpConfigVerifier: TlsSRPConfigVerifier): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func createSRPKeyExchangeServer(keyExchange: Int64, loginParameters: TlsSRPLoginParameters): TlsKeyExchange {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

}