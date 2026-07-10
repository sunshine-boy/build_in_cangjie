// JceTlsDH.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsDH
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use std::io
use std::security

interface for {

    public func generateEphemeral(): Array<Int8> {
    this.localKeyPair = domain.generateKeyPair()
    return domain.encodePublicKey((DHPublicKey)localKeyPair.getPublic())
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    this.peerPublicKey = domain.decodePublicKey(peerValue)
    }

    public func calculateSecret(): TlsSecret {
    return domain.calculateDHAgreement((DHPrivateKey)localKeyPair.getPrivate(), peerPublicKey)
    }

}