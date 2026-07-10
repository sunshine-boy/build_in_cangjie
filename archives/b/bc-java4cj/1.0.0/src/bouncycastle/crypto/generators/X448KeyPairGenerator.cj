// X448KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.X448KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use std::security

class X448KeyPairGenerator {

    public func init(parameters: KeyGenerationParameters) {
    this.random = parameters.getRandom()
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("X448KeyGen", 224, null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let privateKey: X448PrivateKeyParameters = X448PrivateKeyParameters(random)
    let publicKey: X448PublicKeyParameters = privateKey.generatePublicKey()
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}