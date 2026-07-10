// SM2KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.SM2KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::BigIntegers
use std::math
use std::security

class SM2KeyPairGenerator {

    public func isOutOfRangeD(d: BigInt, n: BigInt): Bool {
    return d.compareTo(ONE) < 0 || (d.compareTo(n - BigIntegers.ONE) >= 0)
    }

}