// ECKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.ECKeyPairGenerator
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

class ECKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let ecP: ECKeyGenerationParameters = (param as ECKeyGenerationParameters)
    this.random = ecP.getRandom()
    this.params = ecP.getDomainParameters()
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(name, ConstraintUtils.bitsOfSecurityFor(this.params.getCurve()), ecP.getDomainParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let n: BigInt = params.getN()
    let nBitLength: Int64 = n.bitLength()
    let minWeight: Int64 = nBitLength >>> 2
    var d: BigInt
    while ()        {
            d = BigIntegers.createRandomBigInteger(nBitLength, random)) {
        )            {
                continue;
            }
        if (WNafUtil.getNafWeight(d) < minWeight) {
            continue
        }
        break
        if (isOutOfRangeD(d, n
    }
    let Q: ECPoint = createBasePointMultiplier().multiply(params.getG(), d)
    return new AsymmetricCipherKeyPair(            new ECPublicKeyParameters(Q, params),            new ECPrivateKeyParameters(d, params))
    }

    public func isOutOfRangeD(d: BigInt, n: BigInt): Bool {
    return d.compareTo(ONE) < 0 || (d.compareTo(n) >= 0)
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

}