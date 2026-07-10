// CramerShoupParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.CramerShoupParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::params::CramerShoupParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class CramerShoupParametersGenerator {

    public func init(size: Int64, certainty: Int64, random: SecureRandom) {
    this.size = size
    this.certainty = certainty
    this.random = random
    }

    public func generateParameters(): CramerShoupParameters {
    //
    //
    // find a safe prime p where p = 2*q + 1, where p and q are prime.
    //
    e prime.      //        BigInteger[] safePrimes = ParametersHelper.generateSafePrimes(size, certainty, random)
    //        BigInteger p = safePrimes[0];
    let q: BigInt = safePrimes[1]
    let g1: BigInt = ParametersHelper.selectGenerator(q, random)
    let g2: BigInt = ParametersHelper.selectGenerator(q, random)
    while (g1 == g2)        {
            g2 = ParametersHelper.selectGenerator(q, random) {
    }
    return new CramerShoupParameters(q, g1, g2, SHA256Digest.newInstance())
    }

}