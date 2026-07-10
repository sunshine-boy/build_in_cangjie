// ElGamalParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.ElGamalParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ElGamalParametersGenerator {

    public func init(size: Int64, certainty: Int64, random: SecureRandom) {
    this.size = size
    this.certainty = certainty
    this.random = random
    }

    public func generateParameters(): ElGamalParameters {
    //
    //
    // find a safe prime p where p = 2*q + 1, where p and q are prime.
    //
    //        BigInteger[] safePrimes = DHParametersHelper.generateSafePrimes(size, certainty, random, false);
    //
    //        BigInteger p = safePrimes[0];
    //        BigInteger q = safePrimes[1];
    //        BigInteger g = DHParametersHelper.selectGenerator(p, q, random);
    // Generate a safe prime p (p == 2.q + 1) for which 2 has order q
    e prime.      //s order q        BigInteger[] safePrimes = DHParametersHelper.generateSafePrimes(size, certainty, random, true)
    let p: BigInt = safePrimes[0]
    //        BigInteger q = safePrimes[1];
    //        assert (p.intValue() & 7) == 7;
    let g: BigInt = BigIntegers.TWO
    return ElGamalParameters(p, g)
    }

}