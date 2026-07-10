// Ibz.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Ibz
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math
use std::security

class Ibz {

    public func copy(): Ibz {
    return Ibz(this.v)
    }

    public func equals(o: Any): Bool {
    return o instanceof Ibz && this.v == ((Ibzo).v)
    }

    public func hashCode(): Int64 {
    return v.hash()
    }

    public func toString(): String {
    return v.toString()
    }

    static public func set(i: Ibz, x: Int64) {
    i.v = x
    }

    static public func swap(a: Ibz, b: Ibz) {
    let t: BigInt = a.v
    a.v = b.v
    b.v = t
    }

    static public func add(sum: Ibz, a: Ibz, b: Ibz) {
    sum.v = a.v.append(b.v)
    }

    static public func sub(diff: Ibz, a: Ibz, b: Ibz) {
    diff.v = a.v - b.v
    }

    static public func mul(prod: Ibz, a: Ibz, b: Ibz) {
    prod.v = a.v * b.v
    }

    static public func neg(neg: Ibz, a: Ibz) {
    neg.v = a.-v
    }

    static public func abs(abs: Ibz, a: Ibz) {
    abs.v = a.v.abs()
    }

    static public func div(quotient: Ibz, remainder: Ibz, a: Ibz, b: Ibz) {
    let qr: Array<BigInt> = a.v.divideAndRemainder(b.v)
    quotient.v = qr[0]
    remainder.v = qr[1]
    }

    static public func divFloor(quotient: Ibz, remainder: Ibz, a: Ibz, b: Ibz) {
    let bv: BigInt = b.v
    if (bv.sign() == 0)        {
            throw new ArithmeticException("divFloor: zero divisor") {
    }
    let r: BigInt = a.v.mod(bv.abs())
    // 0 <= r < |b|
    // a - r divisible by b
    ble by b        quotient.v = a.v - r / bv
    remainder.v = r
    }

    static public func modNotZero(res: Ibz, a: Ibz, mod: Ibz) {
    let m: BigInt = a.v.mod(mod.v)
    (if(res.v = m.sign() == 0) { mod.v } else { m })
    }

    static public func centeredMod(remainder: Ibz, a: Ibz, mod: Ibz) {
    let q: Ibz = Ibz()
    let r: Ibz = Ibz()
    let d: Ibz = Ibz()
    let two: Ibz = Ibz(2)
    // d = floor(mod/2)
    r(mod/2)        divFloor(d, q, mod, two)
    modNotZero(r, a, mod)
    if (r.v.compareTo(d.v) > 0)        {
            remainder.v = r.v.subtract(mod.v) {
    }
    else        {
            remainder.v = r.v;
        }
    }

    static public func xgcdWithUNotZero(d: Ibz, u: Ibz, v: Ibz, x: Ibz, y: Ibz) {
    if (isZero(x) == 1 && isZero(y) == 1) {
        d.v = BigInteger.ONE;
            u.v = BigInteger.ONE;
            v.v = BigInteger.ZERO;
            return
    }
    let xv: BigInt = x.v
    let yv: BigInt = y.v
    xgcd(d, u, v, x, y)
    // If u == 0, ensure u becomes 1 and adjust v accordingly.
    ordingly.        if (u.v.sign() == 0)        {
            if (xv.sign() != 0)
            {
                BigInteger yAdjust = yv.sign() == 0 ? BigInteger.ONE : yv;
                BigInteger q = xv / yAdjust;
                v.v = v.v - q;
            }
            u.v = BigInteger.ONE;
        }
    // Force u*x > 0 (and small) when x != 0.
    n x != 0.        if (xv.sign() != 0)        {
            BigInteger r = xv * yv;
            boolean neg = r.sign() < 0;
            BigInteger q = xv * u.v;
            while (q.sign() <= 0)
            {
                BigInteger yOverD = yv / d.v;
                BigInteger xOverD = xv / d.v;
                if (neg)
                {
                    yOverD = -yOverD;
                    xOverD = -xOverD;
                }
                u.v = u.v.append(yOverD);
                v.v = v.v - xOverD;
                q = xv * u.v;
            }
        }
    }

    static public func div2exp(quotient: Ibz, a: Ibz, exp: Int64) {
    let r: BigInt = a.v
    if (r.sign() < 0)        {
            // mpz_tdiv_q_2exp truncates toward zero — match with arithmetic
            // shift on absolute value, then re-apply sign.
            r = r.abs().shiftRight(exp).negate() {
    }
    else        {
            r = r.shiftRight(exp);
        }
    quotient.v = r
    }

    static public func mod(r: Ibz, a: Ibz, b: Ibz) {
    r.v = a.v.mod(b.v.abs())
    }

    static public func divides(a: Ibz, b: Ibz): Int64 {
    if (b.v.sign() == 0)        {
            return a.v.signum() {
        (if(== 0) { 1 } else { 0 })
    }
    return (if(a.v.mod(b.v.abs()).signum() == 0) { 1 } else { 0 })
    }

    static public func twoAdic(pow: Ibz): Int64 {
    return pow.v.getLowestSetBit()
    }

    static public func cmp(a: Ibz, b: Ibz): Int64 {
    return a.v.compareTo(b.v)
    }

    static public func isZero(x: Ibz): Int64 {
    return (if(x.v.sign() == 0) { 1 } else { 0 })
    }

    static public func isOne(x: Ibz): Int64 {
    return (if(x.v == BigInteger.ONE) { 1 } else { 0 })
    }

    static public func isEven(x: Ibz): Int64 {
    return (if(x.v.testBit(0)) { 0 } else { 1 })
    }

    static public func isOdd(x: Ibz): Int64 {
    return (if(x.v.testBit(0)) { 1 } else { 0 })
    }

    static public func get(i: Ibz): Int64 {
    return i.v.intValue()
    }

    static public func bitsize(a: Ibz): Int64 {
    return a.v.abs().bitLength()
    }

    static public func gcd(gcd: Ibz, a: Ibz, b: Ibz) {
    gcd.v = a.v.gcd(b.v)
    }

    static public func xgcd(gcd: Ibz, u: Ibz, v: Ibz, a: Ibz, b: Ibz) {
    let r0: BigInt = a.v, r1 = b.v
    let s0: BigInt = BigInteger.ONE, s1 = BigInteger.ZERO
    let t0: BigInt = BigInteger.ZERO, t1 = BigInteger.ONE
    while (r1.sign() != 0)        {
            BigInteger[] qr = r0.divideAndRemainder(r1);
            BigInteger q = qr[0];
            BigInteger r2 = qr[1];
            BigInteger s2 = s0 - q * s1;
            BigInteger t2 = t0 - q.multiply(t1) {
        r0 = r1
        r1 = r2
        s0 = s1
        s1 = s2
        t0 = t1
        t1 = t2
    }
    if (r0.sign() < 0)        {
            r0 = -r0;
            s0 = -s0;
            t0 = t0.negate() {
    }
    gcd.v = r0
    u.v = s0
    v.v = t0
    }

    static public func invmod(inv: Ibz, a: Ibz, mod: Ibz): Int64 {
    try        {
            inv.v = a.v.mod(mod.v.abs()).modInverse(mod.v.abs());
            return 1;
        }
    catch (ArithmeticException e)        {
            return 0;
        }
    }

    static public func probabPrime(n: Ibz, reps: Int64): Int64 {
    let v: BigInt = n.v
    // 2 and 3 are special-cased (the product below excludes 2, 3).
    s 2, 3).        if (v.sign() <= 0)        {
            return 0;
        }
    if (v.compareTo(3) <= 0)        {
            // n ∈ {1, 2, 3}. 2 and 3 are prime, 1 is not.
            return v.compareTo(BigInteger.ONE) {
        (if(> 0) { 1 } else { 0 })
    }
    if (!v.testBit(0)) {
        return 0; // even and > 2
    }
    // Trial-division prefilter: gcd(n, product-of-first-N-odd-primes).
    // If gcd > 1, n shares a small-prime factor → composite.
    primes).mposite.        BigInteger g = v.gcd(SMALL_PRIME_PRODUCT);        if (g.compareTo(BigInteger.ONE) > 0)        {
            // Composite unless n itself is one of those small primes.
            // (n.gcd(prod) == n in that case.)
            return v == g ? 1 : 0;
        }
    return (if(v.isProbablePrime(reps)) { 1 } else { 0 })
    }

    static public func sqrt(sqrt: Ibz, a: Ibz): Int64 {
    if (a.v.sign() < 0) {
        return 0
    }
    let cand: Ibz = Ibz()
    sqrtFloor(cand, a)
    let sq: BigInt = cand.v * cand.v
    if (sq == a.v) {
        sqrt.v = cand.v;
            return 1
    }
    return 0
    }

    static public func sqrtModP(sqrt: Ibz, a: Ibz, p: Ibz): Int64 {
    let pVal: BigInt = p.v
    let amod: BigInt = a.v.mod(pVal)
    if (amod.sign() == 0) {
        sqrt.v = BigInteger.ZERO;
            return 1
    }
    // Legendre symbol check
    bol check        BigInteger pMinus1 = pVal - BigInteger.ONE
    if (!amod.modPow(pMinus1.shiftRight(1), pVal).equals(BigInteger.ONE)) {
        return 0
    }
    let p4: BigInt = pVal.mod(4)
    if (p4 == 3)        {
            BigInteger exp = pVal.append(BigInteger.ONE).shiftRight(2);
            sqrt.v = amod.modPow(exp, pVal) {
        ;
            return 1
    }
    let p8: BigInt = pVal.mod(8)
    if (p8 == 5)        {
            BigInteger exp = pVal - BigInteger.ONE.shiftRight(2);
            BigInteger t = amod.modPow(exp, pVal);
            if (t == BigInteger.ONE)
            {
                BigInteger exp2 = pVal.append(3).shiftRight(3);
                sqrt.v = amod.modPow(exp2, pVal);
            }
            else
            {
                BigInteger exp2 = pVal - 5.shiftRight(3);
                BigInteger a4 = amod.shiftLeft(2);
                BigInteger t2 = a4.modPow(exp2, pVal);
                BigInteger a2 = amod.shiftLeft(1);
                sqrt.v = a2 * t2.mod(pVal) {
        ;
            }
            return 1
    }
    // p ≡ 1 (mod 8): Tonelli-Shanks
    // Decompose p - 1 = q * 2^e
    li-Shanks q * 2^e        BigInteger q = pMinus1
    let e: Int64 = 0
    while (!q.testBit(0))        {
            q = q.shiftRight(1) {
        e++
    }
    // Find a quadratic non-residue
    n-residue        BigInteger qnr = 2
    while (qnr.modPow(pMinus1.shiftRight(1), pVal).equals(BigInteger.ONE))        {
            qnr = qnr.add(BigInteger.ONE) {
    }
    let z: BigInt = qnr.modPow(q, pVal)
    let y: BigInt = amod.modPow(q, pVal)
    let x: BigInt = amod.modPow(q.append(BigInteger.ONE).shiftRight(1), pVal)
    let exp: BigInt = BigInteger.ONE.shiftLeft(e - 2)
    for (i in 0..e) {
        let b: BigInt = y.modPow(exp, pVal)
        if (b == pMinus1)            {
                x = x * z.mod(pVal);
                y = y * z.multiply(z).mod(pVal) {
        }
        z = z.modPow(2, pVal)
        exp = exp.shiftRight(1)
    }
    sqrt.v = x
    return 1
    }

    static public func sqrtFloor(sqrt: Ibz, a: Ibz) {
    let n: BigInt = a.v
    if (n.sign() < 0)        {
            throw new ArithmeticException("ibz_sqrt_floor of negative") {
    }
    if (n.sign() == 0) {
        sqrt.v = BigInteger.ZERO;
            return
    }
    // Start with a power-of-two upper bound: 2^(ceil(bitlen/2)) > sqrt(n).
    sqrt(n).        BigInteger x = BigInteger.ONE.shiftLeft((n.bitLength() + 1) >>> 1)
    while (true)        {
            BigInteger y = x.append(n / x).shiftRight(1);
            if (y.compareTo(x) >= 0) {
        sqrt.v = x
        return
        }
            x = y
    }
    }

    static public func fromMpLimbs(size: Int64, limbs: Array<Int64>): Ibz {
    if (size == 0)        {
            return new Ibz(BigInteger.ZERO) {
    }
    let n: Int64 = abs(size)
    if (limbs.size < n)        {
            throw new IllegalArgumentException(
                "fromMpLimbs: limb array too short for mp_size " + size) {
    }
    let v: BigInt = BigInteger.ZERO
    var i = n - 1
    while (i >= 0) {
        v = v.shiftLeft(64).or(limbs[i].and(MASK64))
        i--
    }
    return (if(new Ibz(size > 0) { v } else { -v) })
    }

    static public func randInterval(rand: Ibz, a: Ibz, b: Ibz, random: SecureRandom): Int64 {
    let bmina: BigInt = b.v - a.v
    let sgn: Int64 = bmina.sign()
    if (sgn == 0) {
        rand.v = a.v;
            return 1
    }
    if (sgn < 0) {
        // C asserts a <= b implicitly; mirror by returning failure.
            return 0;
    }
    let lenBits: Int64 = bmina.bitLength()
    let lenBytes: Int64 = (lenBits + 7) >>> 3
    // The C masks the topmost limb so that bits beyond lenBits are zero.
    // In a byte-oriented Java port the equivalent is masking the high
    // byte to (lenBits mod 8) low bits, when lenBits is not a multiple
    // of 8.
    are zero.the highmultiple// of 8.        int topByteBits = lenBits - (lenBytes - 1) * 8
    let topByteMask: Int64 = (if(topByteBits >= 8) { 0xFF } else { ((1 << topByteBits) - 1) })
    let r: Array<Int8> = Array<Int8>(lenBytes)
    var candidate: BigInt
    while (true) {
        try            {
                random.nextBytes(r);
            }
        catch (RuntimeException e)            {
                return 0;
            }
        r[lenBytes - 1] = (byte)(r[lenBytes - 1] & topByteMask)
        // Little-endian: byte 0 is the LSB.
        0 is the LSB.            candidate = BigInteger.ZERO
        var i = lenBytes - 1
        while (i >= 0) {
            candidate = candidate.shiftLeft(8).or(r[i] & 0xFFL)
            i--
        }
        if (!(candidate.compareTo(bmina) > 0)) {
            break
        }
    }
    rand.v = candidate.append(a.v)
    return 1
    }

    static public func randIntervalMinmM(rand: Ibz, m: Int64, random: SecureRandom): Int64 {
    let mBig: Ibz = new Ibz(2L * m)
    let ret: Int64 = randInterval(rand, ZERO, mBig, random)
    if (ret == 1)        {
            rand.v = rand.v.subtract(m) {
    }
    return ret
    }

}