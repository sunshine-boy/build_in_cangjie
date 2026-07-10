// DSTU4145KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DSTU4145KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters

class DSTU4145KeyPairGenerator {

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let pair: AsymmetricCipherKeyPair = super.generateKeyPair()
    let pub: ECPublicKeyParameters = (pair.getPublic() as ECPublicKeyParameters)
    let priv: ECPrivateKeyParameters = (pair.getPrivate() as ECPrivateKeyParameters)
    pub = new ECPublicKeyParameters(pub.getQ().negate(), pub.getParameters())
    return AsymmetricCipherKeyPair(pub, priv)
    }

}