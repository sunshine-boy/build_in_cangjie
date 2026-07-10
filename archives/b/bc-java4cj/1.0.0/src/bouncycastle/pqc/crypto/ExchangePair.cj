// ExchangePair.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ExchangePair
// 模块: bouncycastle::pqc::crypto

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class ExchangePair {

    public func getPublicKey(): AsymmetricKeyParameter {
    return publicKey
    }

    public func getSharedValue(): Array<Int8> {
    return Arrays.clone(shared)
    }

}