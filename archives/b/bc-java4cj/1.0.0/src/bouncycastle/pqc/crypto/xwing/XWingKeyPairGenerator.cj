// XWingKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::xwing

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::generators::MLKEMKeyPairGenerator
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::prng::FixedSecureRandom
use bouncycastle::util::Arrays
use std::security

class produces {

    public func initialize(param: KeyGenerationParameters) {
    this.random = param.getRandom()
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    // Step 1: Generate 32-byte random seed
    dom seed        byte[] seed = new byte[32]
    random.nextBytes(seed)
    return genKeyPair(seed)
    }

}