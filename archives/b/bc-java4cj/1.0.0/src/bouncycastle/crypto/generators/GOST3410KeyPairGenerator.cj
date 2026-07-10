// GOST3410KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.GOST3410KeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::GOST3410KeyGenerationParameters
use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::crypto::params::GOST3410PrivateKeyParameters
use bouncycastle::crypto::params::GOST3410PublicKeyParameters
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::BigIntegers
use std::math
use std::security

class GOST3410KeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (GOST3410KeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("GOST3410KeyGen", ConstraintUtils.bitsOfSecurityFor(this.param.getParameters().getP()), this.param.getParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    BigInteger      p, q, a, x, y
    let GOST3410Params: GOST3410Parameters = param.getParameters()
    let random: SecureRandom = param.getRandom()
    q = GOST3410Params.getQ()
    p = GOST3410Params.getP()
    a = GOST3410Params.getA()
    let minWeight: Int64 = 64
    while ()            {
                x = BigIntegers.createRandomBigInteger(256, random)) {
        < 1 || x.compareTo(q) >= 0)                {
                    continue;
                }
        if (WNafUtil.getNafWeight(x) < minWeight) {
            continue
        }
        break
        if (x.signum(
    }
    //
    //
    // calculate the public key.
    //
    public key.          //            y = a.modPow(x, p)
    return new AsymmetricCipherKeyPair(                    new GOST3410PublicKeyParameters(y, GOST3410Params),                    new GOST3410PrivateKeyParameters(x, GOST3410Params))
    }

}