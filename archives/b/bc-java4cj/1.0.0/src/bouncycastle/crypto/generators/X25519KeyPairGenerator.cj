// X25519KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.X25519KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use std::security

class X25519KeyPairGenerator {

    public func init(parameters: KeyGenerationParameters) {
    this.random = parameters.getRandom()
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("X25519KeyGen", 128, null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let privateKey: X25519PrivateKeyParameters = X25519PrivateKeyParameters(random)
    let publicKey: X25519PublicKeyParameters = privateKey.generatePublicKey()
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}