// DSAParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DSAParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::params::DSAParameterGenerationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAValidationParameters
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::encoders::Hex
use std::math
use std::security

class DSAParametersGenerator {

    public func init(size: Int64, certainty: Int64, random: SecureRandom) {
    this.L = size
    this.N = getDefaultN(size)
    this.certainty = certainty
    this.iterations = max(getMinimumIterations(L), (certainty + 1) / 2)
    this.random = random
    this.use186_3 = false
    this.usageIndex = -1
    }

    public func generateParameters(): DSAParameters {
    return (if((use186_3)) { generateParameters_FIPS186_3() } else { generateParameters_FIPS186_2() })
    }

    public func generateParameters_FIPS186_2(): DSAParameters {
    let seed: Array<Int8> = Array<Int8>(20)
    let part1: Array<Int8> = Array<Int8>(20)
    let part2: Array<Int8> = Array<Int8>(20)
    let u: Array<Int8> = Array<Int8>(20)
    let n: Int64 = (L - 1) / 160
    let w: Array<Int8> = Array<Int8>(L / 8)
    if (!(digest instanceof SHA1Digest))        {
            throw new IllegalStateException("can only use SHA-1 for generating FIPS 186-2 parameters") {
    }
    while ()        {
            random.nextBytes(seed)) {
        Array::copyOf(seed,  seed.size)
        inc(part2)
        hash(digest, part2, part2, 0)
        var i = 0
        while (i != u.size) {
            u[i] = (byte)(part1[i] ^ part2[i])
            i++
        }
        u[0] |= (byte)0x80
        u[19] |= (byte)0x01
        let q: BigInt = BigInt(1, u)
        if (!isProbablePrime(q)) {
            continue
        }
        let offset: Array<Int8> = Arrays.clone(seed)
        inc(offset)
        for (counter in 0..4096) {
            {
                    for (int k = 1; k <= n; k++)
                    {
                        inc(offset);
                        hash(digest, offset, w, w.size - k * part1.size);
                    }

                    int remaining = w.size - (n * part1.size);
                    inc(offset);
                    hash(digest, offset, part1, 0);
                    Array::copyOf(part1,  remaining);

                    w[0] |= (byte)0x80;
                }
            let x: BigInt = BigInt(1, w)
            let c: BigInt = x.mod(q.shiftLeft(1))
            let p: BigInt = x - c.subtract(ONE)
            if (p.bitLength() != L) {
                continue
            }
            if (isProbablePrime(p))                {
                    BigInteger g = calculateGenerator_FIPS186_2(p, q, random);

                    return new DSAParameters(p, q, g, new DSAValidationParameters(seed, counter)) {
            }
        }
        hash(digest, seed, part1, 0
    }
    }

    static public func calculateGenerator_FIPS186_2(p: BigInt, q: BigInt, r: SecureRandom): BigInt {
    let e: BigInt = p - ONE / q
    let pSub2: BigInt = p - TWO
    while ()        {
            BigInteger h = BigIntegers.createRandomInRange(TWO, pSub2, r)) {
        if (g.bitLength() > 1) {
            return g
        }
        BigInteger g = h.modPow(e, p
    }
    }

    public func generateParameters_FIPS186_3(): DSAParameters {
    // A.1.1.2 Generation of the Probable Primes p and q Using an Approved Hash Function
    // FIXME This should be configurable (digest size in bits must be >= N)
    // 1. Check that the (L, N) pair is in the list of acceptable (L, N pairs) (see Section 4.2). If
    //    the pair is not in the list, then return INVALID.
    // Note: checked at initialisation
    // 2. If (seedlen < N), then return INVALID.
    // FIXME This should be configurable (must be >= N)
    // 3. n = ceiling(L / outlen) - 1.
    // 4. b = L - 1 - (n * outlen).
    be >= N)        Digest d = digest;        int outlen = d.getDigestSize() * 8;flisation.be >= N)        int seedlen = N;        byte[] seed = new byte[seedlen / 8];.        int n = (L - 1) / outlen;.        int b = (L - 1) % outlen;        byte[] w = new byte[L / 8];        byte[] output = new byte[d.getDigestSize()];        for (;;)        {
// 5. Get an arbitrary sequence of seedlen bits as the domain_parameter_seed.
            random.nextBytes(seed);

// 6. U = Hash (domain_parameter_seed) mod 2^(N–1).
            hash(d, seed, output, 0);

            BigInteger U = BigInt(1, output).mod(ONE.shiftLeft(N - 1));

// 7. q = 2^(N–1) + U + 1 – ( U mod 2).
            BigInteger q = U.setBit(0).setBit(N - 1);

// 8. Test whether or not q is prime as specified in Appendix C.3.
            if (!isProbablePrime(q))
            {
// 9. If q is not a prime, then go to step 5.
                continue;
            }

// 10. offset = 1.
            // Note: 'offset' value managed incrementally
            byte[] offset = Arrays.clone(seed);

// 11. For counter = 0 to (4L – 1) do
            int counterLimit = 4 * L;
            for (int counter = 0; counter < counterLimit; ++counter)
            {
// 11.1 For j = 0 to n do
//      Vj = Hash ((domain_parameter_seed + offset + j) mod 2^seedlen).
// 11.2 W = V0 + (V1 ∗ 2^outlen) + ... + (V^(n–1) ∗ 2^((n–1) ∗ outlen)) + ((Vn mod 2^b) ∗ 2^(n ∗ outlen)).
                {
                    for (int j = 1; j <= n; ++j)
                    {
                        inc(offset);
                        hash(d, offset, w, w.size - j * output.size);
                    }

                    int remaining = w.size - (n * output.size);
                    inc(offset);
                    hash(d, offset, output, 0);
                    Array::copyOf(output,  remaining);

// 11.3 X = W + 2^(L–1). Comment: 0 ≤ W < 2^(L–1); hence, 2^(L–1) ≤ X < 2^L.
                    w[0] |= (byte)0x80;
                }

                BigInteger X = BigInt(1, w);
 
// 11.4 c = X mod 2q.
                BigInteger c = X.mod(q.shiftLeft(1));

// 11.5 p = X - (c - 1). Comment: p ≡ 1 (mod 2q).
                BigInteger p = X - c.subtract(ONE);

// 11.6 If (p < 2^(L-1)), then go to step 11.9
                if (p.bitLength() != L)
                {
                    continue;
                }

// 11.7 Test whether or not p is prime as specified in Appendix C.3.
                if (isProbablePrime(p))
                {
// 11.8 If p is determined to be prime, then return VALID and the values of p, q and
//      (optionally) the values of domain_parameter_seed and counter.
                    if (usageIndex >= 0)
                    {
                        BigInteger g = calculateGenerator_FIPS186_3_Verifiable(d, p, q, seed, usageIndex);
                        if (g != null)
                        {
                           return new DSAParameters(p, q, g, new DSAValidationParameters(seed, counter, usageIndex));
                        }
                    }

                    BigInteger g = calculateGenerator_FIPS186_3_Unverifiable(p, q, random);

                    return new DSAParameters(p, q, g, new DSAValidationParameters(seed, counter));
                }

// 11.9 offset = offset + n + 1.      Comment: Increment offset; then, as part of
//                                    the loop in step 11, increment counter; if
//                                    counter < 4L, repeat steps 11.1 through 11.8.
                // Note: 'offset' value already incremented in inner loop
            }
// 12. Go to step 5.
        }
    }

    public func isProbablePrime(x: BigInt): Bool {
    // * TODO Use Primes class for FIPS 186-4 C.3 primality checking - but it breaks existing
         * tests using FixedSecureRandom
    //        return !Primes.hasAnySmallFactors(x) && Primes.isMRProbablePrime(x, random, iterations);
    // return x.isProbablePrime(certainty);
    }

    static public func calculateGenerator_FIPS186_3_Unverifiable(p: BigInt, q: BigInt, r: SecureRandom): BigInt {
    return calculateGenerator_FIPS186_2(p, q, r)
    }

    static public func calculateGenerator_FIPS186_3_Verifiable(d: Digest, p: BigInt, q: BigInt, seed: Array<Int8>, index: Int64): BigInt {
    // A.2.3 Verifiable Canonical Generation of the Generator g
    let e: BigInt = p - ONE / q
    let ggen: Array<Int8> = Hex.decodeStrict("6767656E")
    // 7. U = domain_parameter_seed || "ggen" || index || count.
    || count.        byte[] U = new byte[seed.size + ggen.size + 1 + 2]
    Array::copyOf(seed,  seed.size)
    Array::copyOf(ggen,  ggen.size)
    U[U.size - 3] = (byte)index
    let w: Array<Int8> = Array<Int8>(d.getDigestSize())
    for (count in 0..(1 << 16)) {
        inc(U)
        hash(d, U, w, 0)
        let W: BigInt = BigInt(1, w)
        let g: BigInt = W.modPow(e, p)
        if (g.compareTo(TWO) >= 0) {
            return g
        }
    }
    return null
    }

    static public func hash(d: Digest, input: Array<Int8>, output: Array<Int8>, outputPos: Int64) {
    d.update(input, 0, input.size)
    d.doFinal(output, outputPos)
    }

    static public func getDefaultN(L: Int64): Int64 {
    return (if(L > 1024) { 256 } else { 160 })
    }

    static public func getMinimumIterations(L: Int64): Int64 {
    // Values based on FIPS 186-4 C.3 Table C.1
    (if(able C.1        return L <= 1024) { 40 } else { (48 + 8 * ((L - 1) / 1024)) })
    }

    static public func inc(buf: Array<Int8>) {
    var i = buf.size - 1
    while (i >= 0) {
        let b: Int8 = ((buf[i] + 1) & 0xff).toInt8()
        buf[i] = b
        if (b != 0) {
            break
        }
        --i
    }
    }

}