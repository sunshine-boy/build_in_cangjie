// JceTlsECDH.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsECDH
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use std::io
use std::security

interface for {

    public func generateEphemeral(): Array<Int8> {
    this.localKeyPair = domain.generateKeyPair()
    return domain.encodePublicKey((ECPublicKey)localKeyPair.getPublic())
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    this.peerPublicKey = domain.decodePublicKey(peerValue)
    }

    public func calculateSecret(): TlsSecret {
    return domain.calculateECDHAgreement( (ECPrivateKey)localKeyPair.getPrivate(), peerPublicKey)
    }

}