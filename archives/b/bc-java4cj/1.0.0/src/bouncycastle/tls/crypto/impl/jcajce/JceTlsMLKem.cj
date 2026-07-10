// JceTlsMLKem.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsMLKem
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use std::io
use std::security

class JceTlsMLKem {

    public func generateEphemeral(): Array<Int8> {
    if (domain.isServer())        {
            SecretKeyWithEncapsulation encap = domain.encapsulate(publicKey);
            this.publicKey = null;
            this.secret = domain.adoptLocalSecret(encap.getEncoded());
            return encap.getEncapsulation() {
    }
    else        {
            KeyPair kp = domain.generateKeyPair();
            this.privateKey = kp.getPrivate();
            return domain.encodePublicKey(kp.getPublic());
        }
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    if (domain.isServer())        {
            this.publicKey = domain.decodePublicKey(peerValue) {
    }
    else        {
            this.secret = domain.decapsulate(privateKey, peerValue);
            this.privateKey = null;
        }
    }

    public func calculateSecret(): TlsSecret {
    let secret: TlsSecret = this.secret
    this.secret = null
    return secret
    }

}