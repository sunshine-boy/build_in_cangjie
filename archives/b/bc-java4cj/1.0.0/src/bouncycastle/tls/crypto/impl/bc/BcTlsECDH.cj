// BcTlsECDH.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsECDH
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use std::io

class for {

    public func generateEphemeral(): Array<Int8> {
    this.localKeyPair = domain.generateKeyPair()
    return domain.encodePublicKey((ECPublicKeyParameters)localKeyPair.getPublic())
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    this.peerPublicKey = domain.decodePublicKey(peerValue)
    }

    public func calculateSecret(): TlsSecret {
    return domain.calculateECDHAgreement((ECPrivateKeyParameters)localKeyPair.getPrivate(), peerPublicKey)
    }

}