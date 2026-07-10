// CramerShoupKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.CramerShoupKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::*
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::CramerShoupKeyGenerationParameters
use bouncycastle::crypto::params::CramerShoupParameters
use bouncycastle::crypto::params::CramerShoupPrivateKeyParameters
use bouncycastle::crypto::params::CramerShoupPublicKeyParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class CramerShoupKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (CramerShoupKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("CramerShoupKeyGen", ConstraintUtils.bitsOfSecurityFor(this.param.getParameters().getP()), this.param.getParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let csParams: CramerShoupParameters = param.getParameters()
    let sk: CramerShoupPrivateKeyParameters = generatePrivateKey(param.getRandom(), csParams)
    let pk: CramerShoupPublicKeyParameters = calculatePublicKey(csParams, sk)
    sk.setPk(pk)
    return AsymmetricCipherKeyPair(pk, sk)
    }

    public func generateRandomElement(p: BigInt, random: SecureRandom): BigInt {
    return BigIntegers.createRandomInRange(ONE, p - ONE, random)
    }

    public func generatePrivateKey(random: SecureRandom, csParams: CramerShoupParameters): CramerShoupPrivateKeyParameters {
    let p: BigInt = csParams.getP()
    let key: CramerShoupPrivateKeyParameters = new CramerShoupPrivateKeyParameters(csParams,            generateRandomElement(p, random), generateRandomElement(p, random),            generateRandomElement(p, random), generateRandomElement(p, random),            generateRandomElement(p, random))
    return key
    }

    public func calculatePublicKey(csParams: CramerShoupParameters, sk: CramerShoupPrivateKeyParameters): CramerShoupPublicKeyParameters {
    let g1: BigInt = csParams.getG1()
    let g2: BigInt = csParams.getG2()
    let p: BigInt = csParams.getP()
    let c: BigInt = g1.modPow(sk.getX1(), p).multiply(g2.modPow(sk.getX2(), p))
    let d: BigInt = g1.modPow(sk.getY1(), p).multiply(g2.modPow(sk.getY2(), p))
    let h: BigInt = g1.modPow(sk.getZ(), p)
    return CramerShoupPublicKeyParameters(csParams, c, d, h)
    }

}