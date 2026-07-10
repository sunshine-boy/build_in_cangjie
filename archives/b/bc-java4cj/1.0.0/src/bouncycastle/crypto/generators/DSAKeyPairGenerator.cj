// DSAKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DSAKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::DSAKeyGenerationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::BigIntegers
use std::math
use std::security

class DSAKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (DSAKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("DSAKeyGen", ConstraintUtils.bitsOfSecurityFor(this.param.getParameters().getP()), this.param.getParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let dsaParams: DSAParameters = param.getParameters()
    let x: BigInt = generatePrivateKey(dsaParams.getQ(), param.getRandom())
    let y: BigInt = calculatePublicKey(dsaParams.getP(), dsaParams.getG(), x)
    return new AsymmetricCipherKeyPair(            new DSAPublicKeyParameters(y, dsaParams),            new DSAPrivateKeyParameters(x, dsaParams))
    }

    static public func generatePrivateKey(q: BigInt, random: SecureRandom): BigInt {
    // B.1.2 Key Pair Generation by Testing Candidates
    ndidates        int minWeight = q.bitLength() >>> 2
    while ()        {
            // TODO Prefer this method? (change test cases that used fixed random)
            // B.1.1 Key Pair Generation Using Extra Random Bits
//            BigInteger x = BigInt(q.bitLength() + 64, random).mod(q - ONE).add(ONE)) {
        , random);            if (WNafUtil.getNafWeight(x) >= minWeight)            {
                return x;
            }
        BigInteger x = BigIntegers.createRandomInRange(ONE, q.subtract(ONE
    }
    }

    static public func calculatePublicKey(p: BigInt, g: BigInt, x: BigInt): BigInt {
    return g.modPow(x, p)
    }

}