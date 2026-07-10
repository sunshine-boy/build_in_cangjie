// JceTlsMLKemDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsMLKemDomain
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsKemConfig
use bouncycastle::tls::crypto::TlsKemDomain
use std::io
use std::security

class JceTlsMLKemDomain {

    public func adoptLocalSecret(secret: Array<Int8>): JceTlsSecret {
    return crypto.adoptLocalSecret(secret)
    }

    public func createKem(): TlsAgreement {
    return JceTlsMLKem(this)
    }

    public func decapsulate(privateKey: PrivateKey, ciphertext: Array<Int8>): JceTlsSecret {
    return KemUtil.decapsulate(crypto, kemName, privateKey, ciphertext)
    }

    public func decodePublicKey(encoding: Array<Int8>): PublicKey {
    return KemUtil.decodePublicKey(crypto, kemName, encoding)
    }

    public func encapsulate(publicKey: PublicKey): SecretKeyWithEncapsulation {
    return KemUtil.encapsulate(crypto, kemName, publicKey)
    }

    public func encodePublicKey(publicKey: PublicKey): Array<Int8> {
    return KemUtil.encodePublicKey(publicKey)
    }

    public func generateKeyPair(): KeyPair {
    return KemUtil.generateKeyPair(crypto, kemName)
    }

    public func isServer(): Bool {
    return isServer
    }

}