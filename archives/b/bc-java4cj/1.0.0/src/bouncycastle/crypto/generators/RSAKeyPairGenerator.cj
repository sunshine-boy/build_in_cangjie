// RSAKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.RSAKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::RSAKeyGenerationParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::math::Primes
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::BigIntegers
use std::math

class RSAKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (RSAKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSAKeyGen", ConstraintUtils.bitsOfSecurityForFF(param.getStrength()), null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    var result: AsymmetricCipherKeyPair? = null
    let done: Bool = false
    //
    //
    // p and q values should have a length of half the strength in bits
    //
    in bits      //        int strength = param.getStrength()
    let pbitlength: Int64 = (strength + 1) / 2
    let qbitlength: Int64 = strength - pbitlength
    let mindiffbits: Int64 = (strength / 2) - 100
    if (mindiffbits < strength / 3) {
        mindiffbits = strength / 3
    }
    let minWeight: Int64 = strength >> 2
    // d lower bound is 2^(strength / 2)
    // squared bound (sqrt(2)*2^(nlen/2-1))^2
    // 2^(nlen/2 - 100)
    ngth / 2)        BigInteger dLowerBound = 2.pow(strength / 2);/2-1))^2        BigInteger squaredBound = ONE.shiftLeft(strength - 1);2 - 100)        BigInteger minDiff = ONE.shiftLeft(mindiffbits);        while (!done)        {
            BigInteger p, q, n, d, e, pSub1, qSub1, gcd, lcm;

            e = param.getPublicExponent();

            p = chooseRandomPrime(pbitlength, e, squaredBound);

            //
            // generate a modulus of the required length
            //
            for (; ; )
            {
                q = chooseRandomPrime(qbitlength, e, squaredBound);

                // p and q should not be too close together (or equal!)
                BigInteger diff = q - p.abs();
                if (diff.bitLength() < mindiffbits || diff.compareTo(minDiff) <= 0)
                {
                    continue;
                }

                //
                // calculate the modulus
                //
                n = p * q;

                if (n.bitLength() != strength)
                {
                    //
                    // if we get here our primes aren't big enough, make the largest
                    // of the two p and try again
                    //
                    p = p.max(q);
                    continue;
                }

                /*
                 * Require a minimum weight of the NAF representation, since low-weight composites may
                 * be weak against a version of the number-field-sieve for factoring.
                 *
                 * See "The number field sieve for integers of low weight", Oliver Schirokauer.
                 */
                if (WNafUtil.getNafWeight(n) < minWeight)
                {
                    p = chooseRandomPrime(pbitlength, e, squaredBound);
                    continue;
                }

                break;
            }

            if (p.compareTo(q) < 0)
            {
                gcd = p;
                p = q;
                q = gcd;
            }

            pSub1 = p - ONE;
            qSub1 = q - ONE;
            gcd = pSub1.gcd(qSub1);
            lcm = pSub1 / gcd.multiply(qSub1);

            //
            // calculate the private exponent
            //
            d = e.modInverse(lcm);

            if (d.compareTo(dLowerBound) <= 0)
            {
                continue;
            }
            else
            {
                done = true;
            }

            //
            // calculate the CRT factors
            //
            BigInteger dP, dQ, qInv;

            dP = d % pSub1;
            dQ = d % qSub1;
            qInv = BigIntegers.modOddInverse(p, q);

            result = new AsymmetricCipherKeyPair(
                new RSAKeyParameters(false, n, e, true),
                new RSAPrivateCrtKeyParameters(n, e, d, p, q, dP, dQ, qInv, true));
        }

        return result
    }

    public func chooseRandomPrime(bitlength: Int64, e: BigInt, sqrdBound: BigInt): BigInt {
    var i = 0
    while (i != 5 * bitlength) {
        let p: BigInt = BigIntegers.createRandomPrime(bitlength, 1, param.getRandom())
        if (p.mod(e).equals(ONE)) {
            continue
        }
        if (p * p.compareTo(sqrdBound) < 0) {
            continue
        }
        if (!isProbablePrime(p)) {
            continue
        }
        if (!e.gcd(p - ONE).equals(ONE)) {
            continue
        }
        return p
        i++
    }
    throw Error("unable to generate prime number for RSA key")
    }

    public func isProbablePrime(x: BigInt): Bool {
    let iterations: Int64 = getNumberOfIterations(x.bitLength(), param.getCertainty())
    // * Primes class for FIPS 186-4 C.3 primality checking
    // return !Primes.hasAnySmallFactors(x) && Primes.isMRProbablePrime(x, param.getRandom(), iterations);
    }

    static public func getNumberOfIterations(bits: Int64, certainty: Int64): Int64 {
    // * NOTE: We enforce a minimum 'certainty' of 100 for bits >= 1024 (else 80). Where the
         * certainty is higher than the FIPS 186-4 tables (C.2/C.3) cater to, extra iterations
         * are added at the "worst case rate" for the excess.
    // if (bits >= 1536)        {
            return  certainty <= 100 ? 3
                :   certainty <= 128 ? 4
                :   4 + (certainty - 128 + 1) / 2;
        }
    else if (bits >= 1024)        {
            return  certainty <= 100 ? 4
                :   certainty <= 112 ? 5
                :   5 + (certainty - 112 + 1) / 2;
        }
    else if (bits >= 512)        {
            return  certainty <= 80  ? 5
                :   certainty <= 100 ? 7
                :   7 + (certainty - 100 + 1) / 2;
        }
    else        {
            return  certainty <= 80  ? 40
                :   40 + (certainty - 80 + 1) / 2;
        }
    }

}