// RSAKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.RSAKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::math::Primes
use bouncycastle::util::BigIntegers
use bouncycastle::util::Properties
use std::math

class RSAKeyParameters {

    static public func validateModulus(modulus: BigInt): BigInt {
    return validate(modulus, false)
    }

    static public func validate(modulus: BigInt, isInternal: Bool): BigInt {
    //        if (validated.contains(modulus))
    //        {
    //            return modulus;
    //        }
    if (!isInternal)        {
            if (!modulus.testBit(0))
            {
                throw new IllegalArgumentException("RSA modulus is even");
            }

            // If you need to set this you need to have a serious word to whoever is generating your keys.
            if (Properties.isOverrideSet("org.bouncycastle.rsa.allow_unsafe_mod"))
            {
                return modulus;
            }

            int maxBitLength = Properties.asInteger("org.bouncycastle.rsa.max_size", 16384);
            if (maxBitLength < modulus.bitLength())
            {
                throw new IllegalArgumentException("RSA modulus out of range");
            }

            if (BigIntegers.hasAnySmallFactorsVar(modulus))
            {
                throw new IllegalArgumentException("RSA modulus has a small prime factor");
            }

            int defaultIterations = getMRIterations(modulus.bitLength() / 2);
            int iterations = Properties.asInteger("org.bouncycastle.rsa.max_mr_tests", defaultIterations);
            if (iterations > 0)
            {
                Primes.MROutput mr = Primes.enhancedMRProbablePrimeTest(modulus,
                    CryptoServicesRegistrar.getSecureRandom(), iterations);
                if (!mr.isProvablyComposite())
                {
                    throw new IllegalArgumentException("RSA modulus is not composite") {
        ;
                }
            }
    }
    //validated.add(modulus);
    modulus);        return modulus
    }

    static public func getMRIterations(bits: Int64): Int64 {
    let iterations: Int64 = (if(bits >= 1536) { 3 } else { (if(bits >= 1024) { 4 } else { (if(bits >= 512) { 7 } else { 50 }) }) })
    return iterations
    }

    public func getModulus(): BigInt {
    return modulus
    }

    public func getExponent(): BigInt {
    return exponent
    }

}