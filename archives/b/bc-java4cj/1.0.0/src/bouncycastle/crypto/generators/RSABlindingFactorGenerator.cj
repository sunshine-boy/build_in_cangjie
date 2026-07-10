// RSABlindingFactorGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.RSABlindingFactorGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class RSABlindingFactorGenerator {

    public func init(param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;

            key = (RSAKeyParameters)rParam.getParameters();
            random = rParam.getRandom() {
    }
    else        {
            key = (RSAKeyParameters)param;
            random = CryptoServicesRegistrar.getSecureRandom();
        }
    if (key instanceof RSAPrivateCrtKeyParameters)        {
            throw new IllegalArgumentException("generator requires RSA public key") {
    }
    }

    public func generateBlindingFactor(): BigInt {
    if (key == null)        {
            throw new IllegalStateException("generator not initialised") {
    }
    let m: BigInt = key.getModulus()
    let length: Int64 = m.bitLength() - 1
    // must be less than m.bitLength()
    var factor: BigInt
    while (true) {
        factor = BigIntegers.createRandomBigInteger(length, random)
        if (!(factor.compareTo(TWO) < 0 || !BigIntegers.modOddIsCoprime(m, factor))) {
            break
        }
    }
    return factor
    }

}