// DigestingStateAwareMessageSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.DigestingStateAwareMessageSigner
// 模块: bouncycastle::pqc::crypto

use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::AsymmetricKeyParameter

class can {

    public func getUpdatedPrivateKey(): AsymmetricKeyParameter {
    return signer.getUpdatedPrivateKey()
    }

}