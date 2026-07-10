// Ed25519KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use std::security

class Ed25519KeyPairGenerator {

    public func init(parameters: KeyGenerationParameters) {
    this.random = parameters.getRandom()
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("Ed25519KeyGen", 128, null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let privateKey: Ed25519PrivateKeyParameters = Ed25519PrivateKeyParameters(random)
    let publicKey: Ed25519PublicKeyParameters = privateKey.generatePublicKey()
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}