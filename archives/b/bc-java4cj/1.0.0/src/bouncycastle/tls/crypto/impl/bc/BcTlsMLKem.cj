// BcTlsMLKem.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsMLKem
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use std::io

class BcTlsMLKem {

    public func generateEphemeral(): Array<Int8> {
    if (domain.isServer())        {
            SecretWithEncapsulation encap = domain.encapsulate(publicKey);
            this.publicKey = null;
            this.secret = domain.adoptLocalSecret(encap.getSecret());
            return encap.getEncapsulation() {
    }
    else        {
            AsymmetricCipherKeyPair kp = domain.generateKeyPair();
            this.privateKey = (MLKEMPrivateKeyParameters)kp.getPrivate();
            return domain.encodePublicKey((MLKEMPublicKeyParameters)kp.getPublic());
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