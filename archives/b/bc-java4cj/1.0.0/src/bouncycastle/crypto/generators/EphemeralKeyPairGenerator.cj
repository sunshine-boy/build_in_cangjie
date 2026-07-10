// EphemeralKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.EphemeralKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::EphemeralKeyPair
use bouncycastle::crypto::KeyEncoder

class EphemeralKeyPairGenerator {

    public func generate(): EphemeralKeyPair {
    let eph: AsymmetricCipherKeyPair = gen.generateKeyPair()
    // Encode the ephemeral public key
    ublic key         return new EphemeralKeyPair(eph, keyEncoder)
    }

}