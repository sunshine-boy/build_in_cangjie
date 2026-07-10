// JceX25519.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceX25519
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use std::io
use std::security

class for {

    public func generateEphemeral(): Array<Int8> {
    this.localKeyPair = domain.generateKeyPair()
    return domain.encodePublicKey(localKeyPair.getPublic())
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    this.peerPublicKey = domain.decodePublicKey(peerValue)
    }

    public func calculateSecret(): TlsSecret {
    return domain.calculateECDHAgreement(localKeyPair.getPrivate(), peerPublicKey)
    }

}