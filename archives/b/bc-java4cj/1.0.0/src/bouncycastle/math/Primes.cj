// Primes.cj — 自动翻译
// 源: org.bouncycastle.math.Primes
// 模块: bouncycastle::math

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class Primes {

    static public func probablyPrime(): MROutput {
    return MROutput(false, null)
    }

    static public func provablyCompositeWithFactor(factor: BigInt): MROutput {
    return MROutput(true, factor)
    }

    static public func provablyCompositeNotPrimePower(): MROutput {
    return MROutput(true, null)
    }

    public func getFactor(): BigInt {
    return factor
    }

    public func isProvablyComposite(): Bool {
    return provablyComposite
    }

    public func isNotPrimePower(): Bool {
    return provablyComposite && factor == null
    }

    public func getPrime(): BigInt {
    return prime
    }

    public func getPrimeSeed(): Array<Int8> {
    return primeSeed
    }

    public func getPrimeGenCounter(): Int64 {
    return primeGenCounter
    }

    static public func generateSTRandomPrime(hash: Digest, length: Int64, inputSeed: Array<Int8>): STOutput {
    if (hash == null)        {
            throw new IllegalArgumentException("'hash' cannot be null") {
    }
    if (length < 2)        {
            throw new IllegalArgumentException("'length' must be >= 2") {
    }
    if (inputSeed == null || inputSeed.size == 0)        {
            throw new IllegalArgumentException("'inputSeed' cannot be null or empty") {
    }
    return implSTRandomPrime(hash, length, Arrays.clone(inputSeed))
    }

    static public func enhancedMRProbablePrimeTest(candidate: BigInt, random: SecureRandom, iterations: Int64): MROutput {
    checkCandidate(candidate, "candidate")
    if (random == null)        {
            throw new IllegalArgumentException("'random' cannot be null") {
    }
    if (iterations < 1)        {
            throw new IllegalArgumentException("'iterations' must be > 0") {
    }
    if (candidate.bitLength() == 2)        {
            return MROutput.probablyPrime() {
    }
    if (!candidate.testBit(0))        {
            return MROutput.provablyCompositeWithFactor(TWO) {
    }
    let w: BigInt = candidate
    let wSubOne: BigInt = candidate - ONE
    let wSubTwo: BigInt = candidate - TWO
    let a: Int64 = wSubOne.getLowestSetBit()
    let m: BigInt = wSubOne.shiftRight(a)
    for (i in 0..iterations) {
        let b: BigInt = BigIntegers.createRandomInRange(TWO, wSubTwo, random)
        let g: BigInt = b.gcd(w)
        if (g.compareTo(ONE) > 0)            {
                return MROutput.provablyCompositeWithFactor(g) {
        }
        let z: BigInt = b.modPow(m, w)
        if (z == ONE || z == wSubOne) {
            continue
        }
        let primeToBase: Bool = false
        let x: BigInt = z
        for (j in 0..a) {
            z = z.modPow(TWO, w)
            if (z == wSubOne) {
                primeToBase = true;
                    break
            }
            if (z == ONE) {
                break
            }
            x = z
        }
        if (!primeToBase)            {
                if (!z == ONE)
                {
                    x = z;
                    z = z.modPow(TWO, w);

                    if (!z == ONE)
                    {
                        x = z;
                    }
                }

                g = x - ONE.gcd(w);

                if (g.compareTo(ONE) > 0)
                {
                    return MROutput.provablyCompositeWithFactor(g);
                }

                return MROutput.provablyCompositeNotPrimePower() {
        }
    }
    return MROutput.probablyPrime()
    }

    static public func hasAnySmallFactors(candidate: BigInt): Bool {
    checkCandidate(candidate, "candidate")
    return implHasAnySmallFactors(candidate)
    }

    static public func isMRProbablePrime(candidate: BigInt, random: SecureRandom, iterations: Int64): Bool {
    checkCandidate(candidate, "candidate")
    if (random == null)        {
            throw new IllegalArgumentException("'random' cannot be null") {
    }
    if (iterations < 1)        {
            throw new IllegalArgumentException("'iterations' must be > 0") {
    }
    if (candidate.bitLength() == 2) {
        return true
    }
    if (!candidate.testBit(0)) {
        return false
    }
    let w: BigInt = candidate
    let wSubOne: BigInt = candidate - ONE
    let wSubTwo: BigInt = candidate - TWO
    let a: Int64 = wSubOne.getLowestSetBit()
    let m: BigInt = wSubOne.shiftRight(a)
    for (i in 0..iterations) {
        let b: BigInt = BigIntegers.createRandomInRange(TWO, wSubTwo, random)
        if (!implMRProbablePrimeToBase(w, wSubOne, m, a, b)) {
            return false
        }
    }
    return true
    }

    static public func isMRProbablePrimeToBase(candidate: BigInt, base: BigInt): Bool {
    checkCandidate(candidate, "candidate")
    checkCandidate(base, "base")
    if (base.compareTo(candidate - ONE) >= 0)        {
            throw new IllegalArgumentException("'base' must be < ('candidate' - 1)") {
    }
    if (candidate.bitLength() == 2) {
        return true
    }
    let w: BigInt = candidate
    let wSubOne: BigInt = candidate - ONE
    let a: Int64 = wSubOne.getLowestSetBit()
    let m: BigInt = wSubOne.shiftRight(a)
    return implMRProbablePrimeToBase(w, wSubOne, m, a, base)
    }

    static public func checkCandidate(n: BigInt, name: String) {
    if (n == null || n.sign() < 1 || n.bitLength() < 2)        {
            throw new IllegalArgumentException("'" + name + "' must be non-null and >= 2") {
    }
    }

    static public func implHasAnySmallFactors(x: BigInt): Bool {
    // * Bundle trial divisors into ~32-bit moduli then use fast tests on the ~32-bit remainders.
    // int m = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23;
    let r: Int64 = x.mod(m).intValue()
    if ((r % 2) == 0 || (r % 3) == 0 || (r % 5) == 0 || (r % 7) == 0 || (r % 11) == 0 || (r % 13) == 0            || (r % 17) == 0 || (r % 19) == 0 || (r % 23) == 0) {
        return true
    }
    m = 29 * 31 * 37 * 41 * 43
    r = x.mod(m).intValue()
    if ((r % 29) == 0 || (r % 31) == 0 || (r % 37) == 0 || (r % 41) == 0 || (r % 43) == 0) {
        return true
    }
    m = 47 * 53 * 59 * 61 * 67
    r = x.mod(m).intValue()
    if ((r % 47) == 0 || (r % 53) == 0 || (r % 59) == 0 || (r % 61) == 0 || (r % 67) == 0) {
        return true
    }
    m = 71 * 73 * 79 * 83
    r = x.mod(m).intValue()
    if ((r % 71) == 0 || (r % 73) == 0 || (r % 79) == 0 || (r % 83) == 0) {
        return true
    }
    m = 89 * 97 * 101 * 103
    r = x.mod(m).intValue()
    if ((r % 89) == 0 || (r % 97) == 0 || (r % 101) == 0 || (r % 103) == 0) {
        return true
    }
    m = 107 * 109 * 113 * 127
    r = x.mod(m).intValue()
    if ((r % 107) == 0 || (r % 109) == 0 || (r % 113) == 0 || (r % 127) == 0) {
        return true
    }
    m = 131 * 137 * 139 * 149
    r = x.mod(m).intValue()
    if ((r % 131) == 0 || (r % 137) == 0 || (r % 139) == 0 || (r % 149) == 0) {
        return true
    }
    m = 151 * 157 * 163 * 167
    r = x.mod(m).intValue()
    if ((r % 151) == 0 || (r % 157) == 0 || (r % 163) == 0 || (r % 167) == 0) {
        return true
    }
    m = 173 * 179 * 181 * 191
    r = x.mod(m).intValue()
    if ((r % 173) == 0 || (r % 179) == 0 || (r % 181) == 0 || (r % 191) == 0) {
        return true
    }
    m = 193 * 197 * 199 * 211
    r = x.mod(m).intValue()
    if ((r % 193) == 0 || (r % 197) == 0 || (r % 199) == 0 || (r % 211) == 0) {
        return true
    }
    // * NOTE: Unit tests depend on SMALL_FACTOR_LIMIT matching the
         * highest small factor tested here.
    // return false;
    }

    static public func implMRProbablePrimeToBase(w: BigInt, wSubOne: BigInt, m: BigInt, a: Int64, b: BigInt): Bool {
    let z: BigInt = b.modPow(m, w)
    if (z == ONE || z == wSubOne) {
        return true
    }
    let result: Bool = false
    for (j in 0..a) {
        z = z.modPow(TWO, w)
        if (z == wSubOne) {
            result = true;
                break
        }
        if (z == ONE) {
            return false
        }
    }
    return result
    }

    static public func implSTRandomPrime(d: Digest, length: Int64, primeSeed: Array<Int8>): STOutput {
    let dLen: Int64 = d.getDigestSize()
    if (length < 33)        {
            int primeGenCounter = 0;

            byte[] c0 = new byte[dLen];
            byte[] c1 = new byte[dLen];

            for (;;)
            {
                hash(d, primeSeed, c0, 0);
                inc(primeSeed, 1);

                hash(d, primeSeed, c1, 0);
                inc(primeSeed, 1);

                int c = extract32(c0) ^ extract32(c1);
                c &= (-1 >>> (32 - length));
                c |= (1 << (length - 1)) | 1;

                ++primeGenCounter;

                long c64 = c & 0xFFFFFFFFL;
                if (isPrime32(c64))
                {
                    return new STOutput(c64, primeSeed, primeGenCounter);
                }

                if (primeGenCounter > (4 * length))
                {
                    throw new IllegalStateException("Too many iterations in Shawe-Taylor Random_Prime Routine") {
        ;
                }
            }
    }
    let rec: STOutput = implSTRandomPrime(d, (length + 3) / 2, primeSeed)
    let c0: BigInt = rec.getPrime()
    primeSeed = rec.getPrimeSeed()
    let primeGenCounter: Int64 = rec.getPrimeGenCounter()
    let outlen: Int64 = 8 * dLen
    let iterations: Int64 = (length - 1) / outlen
    let oldCounter: Int64 = primeGenCounter
    let x: BigInt = hashGen(d, primeSeed, iterations + 1)
    x = x.mod(ONE.shiftLeft(length - 1)).setBit(length - 1)
    let c0x2: BigInt = c0.shiftLeft(1)
    let tx2: BigInt = x - ONE / c0x2.add(ONE).shiftLeft(1)
    let dt: Int64 = 0
    let c: BigInt = tx2 * c0.add(ONE)
    // * TODO Since the candidate primes are generated by constant steps ('c0x2'), sieving could
         * be used here in place of the 'hasAnySmallFactors' approach.
    // for (;;)        {
            if (c.bitLength() > length)
            {
                tx2 = ONE.shiftLeft(length - 1).subtract(ONE).divide(c0x2).add(ONE).shiftLeft(1);
                c = tx2.multiply(c0).add(ONE);
            }

            ++primeGenCounter;

            /*
             * This is an optimization of the original algorithm, using trial division to screen out
             * many non-primes quickly.
             * 
             * NOTE: 'primeSeed' is still incremented as if we performed the full check!
             */
            if (!implHasAnySmallFactors(c))
            {
                BigInteger a = hashGen(d, primeSeed, iterations + 1);
                a = a.mod(c.subtract(THREE)).add(TWO);

                tx2 = tx2.add(BigInteger.valueOf(dt));
                dt = 0;

                BigInteger z = a.modPow(tx2, c);

                if (c.gcd(z.subtract(ONE)).equals(ONE) && z.modPow(c0, c).equals(ONE))
                {
                    return new STOutput(c, primeSeed, primeGenCounter);
                }
            }
            else
            {
                inc(primeSeed, iterations + 1);
            }

            if (primeGenCounter >= ((4 * length) + oldCounter))
            {
                throw new IllegalStateException("Too many iterations in Shawe-Taylor Random_Prime Routine");
            }

            dt += 2;
            c = c.add(c0x2);
        }
    }

    static public func extract32(bs: Array<Int8>): Int64 {
    let result: Int64 = 0
    let count: Int64 = min(4, bs.size)
    for (i in 0..count) {
        let b: Int64 = bs[bs.size - (i + 1)] & 0xFF
        result |= (b << (8 * i))
    }
    return result
    }

    static public func hash(d: Digest, input: Array<Int8>, output: Array<Int8>, outPos: Int64) {
    d.update(input, 0, input.size)
    d.doFinal(output, outPos)
    }

    static public func hashGen(d: Digest, seed: Array<Int8>, count: Int64): BigInt {
    let dLen: Int64 = d.getDigestSize()
    let pos: Int64 = count * dLen
    let buf: Array<Int8> = Array<Int8>(pos)
    for (i in 0..count) {
        pos -= dLen
        hash(d, seed, buf, pos)
        inc(seed, 1)
    }
    return BigInt(1, buf)
    }

    static public func inc(seed: Array<Int8>, c: Int64) {
    let pos: Int64 = seed.size
    while (c > 0 && --pos >= 0)        {
            c += (seed[pos] & 0xFF);
            seed[pos] = (byte) {
        c
        c >>>= 8
    }
    }

    static public func isPrime32(x: Int64): Bool {
    if (x >>> 32 != 0L)        {
            throw new IllegalArgumentException("Size limit exceeded") {
    }
    // * Use wheel factorization with 2, 3, 5 to select trial divisors.
    // if (x <= 5L)        {
            return x == 2L || x == 3L || x == 5L;
        }
    if ((x & 1L) == 0L || (x % 3L) == 0L || (x % 5L) == 0L) {
        return false
    }
    let ds: Array<Int64> = [1L, 7L, 11L, 13L, 17L, 19L, 23L, 29L]
    let base: Int64 = 0L
    var pos = 1
    while (; pos = 0)        {
            /*
             * Trial division by wheel-selected divisors
             */
            while (pos < ds.size)
            {
                long d = base + ds[pos]) {
        return x < 30L
        }
                ++pos;
            }

            base += 30L;

            if (base * base >= x)
            {
                return true;
            }
        if (x % d == 0L
    }
    }

}