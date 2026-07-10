// BcX25519.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcX25519
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::io

class for {

    public func generateEphemeral(): Array<Int8> {
    X25519.generatePrivateKey(crypto.getSecureRandom(), privateKey)
    let publicKey: Array<Int8> = Array<Int8>(X25519.POINT_SIZE)
    X25519.generatePublicKey(privateKey, 0, publicKey, 0)
    return publicKey
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    if (peerValue == null || peerValue.size != X25519.POINT_SIZE)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    Array::copyOf(peerValue,  X25519.POINT_SIZE)
    }

    public func calculateSecret(): TlsSecret {
    try        {
            byte[] secret = new byte[X25519.POINT_SIZE];
            if (!X25519.calculateAgreement(privateKey, 0, peerPublicKey, 0, secret, 0))
            {
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
            }

            return crypto.adoptLocalSecret(secret);
        }
    finally        {
            privateKey.fill((byte)0);
            peerPublicKey.fill((byte)0);
        }
    }

}