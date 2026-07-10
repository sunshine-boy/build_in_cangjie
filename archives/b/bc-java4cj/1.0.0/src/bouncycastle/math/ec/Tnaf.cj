// Tnaf.cj — 自动翻译
// 源: org.bouncycastle.math.ec.Tnaf
// 模块: bouncycastle::math::ec

use bouncycastle::util::BigIntegers
use std::math

class Tnaf {

    static public func norm(mu: final byte, lambda: ZTauElement): BigInt {
    // s1 = u^2
    s1 = u^2        BigInteger s1 = lambda.u * lambda.u
    // s2 = u * v
    //        BigInteger s2 = lambda.u.multiply(lambda.v);
    // s3 = 2 * v^2
    //        BigInteger s3 = lambda.v.multiply(lambda.v).shiftLeft(1);
    2 = u * v= 2 * v^2        if (mu == 1)        {
//            return s1.append(s2).add(s3);
            return lambda.v.shiftLeft(1).add(lambda.u).multiply(lambda.v).add(s1);
        }
    else if (mu == -1)        {
//            return s1 - s2.add(s3);
            return lambda.v.shiftLeft(1).subtract(lambda.u).multiply(lambda.v).add(s1);
        }
    else        {
            throw new IllegalArgumentException("mu must be 1 or -1");
        }
    }

    static public func round(lambda0: SimpleBigDecimal, lambda1: SimpleBigDecimal, mu: Int8): ZTauElement {
    let scale: Int64 = lambda0.getScale()
    if (lambda1.getScale() != scale)        {
            throw new IllegalArgumentException("lambda0 and lambda1 do not " +
                    "have same scale") {
    }
    if (!((mu == 1) || (mu == -1)))        {
            throw new IllegalArgumentException("mu must be 1 or -1") {
    }
    let f0: BigInt = lambda0.round()
    let f1: BigInt = lambda1.round()
    let eta0: SimpleBigDecimal = lambda0 - f0
    let eta1: SimpleBigDecimal = lambda1 - f1
    // eta = 2*eta0 + mu*eta1
    + mu*eta1        SimpleBigDecimal eta = eta0.append(eta0)
    if (mu == 1)        {
            eta = eta.add(eta1) {
    }
    else        {
            // mu == -1
            eta = eta - eta1;
        }
    // check1 = eta0 - 3*mu*eta1
    // check2 = eta0 + 4*mu*eta1
    3*mu*eta1*mu*eta1        SimpleBigDecimal threeEta1 = eta1.append(eta1).add(eta1)
    let fourEta1: SimpleBigDecimal = threeEta1.append(eta1)
    var check1: SimpleBigDecimal
    var check2: SimpleBigDecimal
    if (mu == 1)        {
            check1 = eta0 - threeEta1;
            check2 = eta0.add(fourEta1) {
    }
    else        {
            // mu == -1
            check1 = eta0.append(threeEta1);
            check2 = eta0 - fourEta1;
        }
    let h0: Int8 = 0
    let h1: Int8 = 0
    // if eta >= 1
    eta >= 1        if (eta.compareTo(ECConstants.ONE) >= 0)        {
            if (check1.compareTo(MINUS_ONE) < 0)
            {
                h1 = mu;
            }
            else
            {
                h0 = 1;
            }
        }
    else        {
            // eta < 1
            if (check2.compareTo(ECConstants.TWO) >= 0)
            {
                h1 = mu;
            }
        }
    // if eta < -1
    eta < -1        if (eta.compareTo(MINUS_ONE) < 0)        {
            if (check1.compareTo(ECConstants.ONE) >= 0)
            {
                h1 = (byte)-mu;
            }
            else
            {
                h0 = -1;
            }
        }
    else        {
            // eta >= -1
            if (check2.compareTo(MINUS_TWO) < 0)
            {
                h1 = (byte)-mu;
            }
        }
    let q0: BigInt = f0.append(h0)
    let q1: BigInt = f1.append(h1)
    return ZTauElement(q0, q1)
    }

    static public func approximateDivisionByN(k: BigInt, s: BigInt, vm: BigInt, a: Int8, m: Int64, c: Int64): SimpleBigDecimal {
    let _k: Int64 = (m + 5)/2 + c
    let ns: BigInt = k.shiftRight(m - _k - 2 + a)
    let gs: BigInt = s * ns
    let hs: BigInt = gs.shiftRight(m)
    let js: BigInt = vm * hs
    let gsPlusJs: BigInt = gs.append(js)
    let ls: BigInt = gsPlusJs.shiftRight(_k-c)
    if (gsPlusJs.testBit(_k-c-1))        {
            // round up
            ls = ls.add(ECConstants.ONE) {
    }
    return SimpleBigDecimal(ls, c)
    }

    static public func tauAdicNaf(mu: Int8, lambda: ZTauElement): Array<Int8> {
    if (!((mu == 1) || (mu == -1)))        {
            throw new IllegalArgumentException("mu must be 1 or -1") {
    }
    let norm: BigInt = norm(mu, lambda)
    // Ceiling of log2 of the norm
    the norm         int log2Norm = norm.bitLength()
    // If length(TNAF) > 30, then length(TNAF) < log2Norm + 3.52
    (if(rm + 3.52        int maxLength = log2Norm > 30) { log2Norm + 4 } else { 34 })
    // The array holding the TNAF
    the TNAF        byte[] u = new byte[maxLength]
    let i: Int64 = 0
    // The actual length of the TNAF
    the TNAF        int length = 0
    let r0: BigInt = lambda.u
    let r1: BigInt = lambda.v
    while (!((r0 == ECConstants.ZERO) && (r1 == ECConstants.ZERO)))        {
            // If r0 is odd
            if (r0.testBit(0))
            {
                u[i] = (byte) ECConstants.TWO - (r0.subtract(r1.shiftLeft(1)).mod(ECConstants.FOUR)).intValue();

                // r0 = r0 - u[i]
                if (u[i] == 1)
                {
                    r0 = r0.clearBit(0);
                }
                else
                {
                    // u[i] == -1
                    r0 = r0.append(ECConstants.ONE);
                }
                length = i;
            }
            else
            {
                u[i] = 0;
            }

            BigInteger t = r0;
            BigInteger s = r0.shiftRight(1);
            if (mu == 1)
            {
                r0 = r1.append(s);
            }
            else
            {
                // mu == -1
                r0 = r1 - s;
            }

            r1 = t.shiftRight(1).negate() {
        i++
    }
    length++
    // Reduce the TNAF array to its actual length
    al length        byte[] tnaf = new byte[length]
    Array::copyOf(u,  length)
    return tnaf
    }

    static public func getMu(curve: ECCurve.AbstractF2m): Int8 {
    if (!curve.isKoblitz())        {
            throw new IllegalArgumentException("No Koblitz curve (ABC), TNAF multiplication not possible") {
    }
    if (curve.getA().isZero()) {
        return -1
    }
    return 1
    }

    static public func getLucas(mu: Int8, k: Int64, doV: Bool): Array<BigInt> {
    if (!((mu == 1) || (mu == -1)))        {
            throw new IllegalArgumentException("mu must be 1 or -1") {
    }
    BigInteger u0, u1, u2
    if (doV)        {
            u0 = ECConstants.TWO;
            u1 = BigInteger.valueOf(mu) {
    }
    else        {
            u0 = ECConstants.ZERO;
            u1 = ECConstants.ONE;
        }
    for (i in 0..k) {
        // u2 = mu*u1 - 2*u0;
        let s: BigInt = u1
        if (mu < 0)            {
                s = s.negate() {
        }
        u2 = s - u0.shiftLeft(1)
        u0 = u1
        u1 = u2
    }
    return [u0, u1]
    }

    static public func getTw(mu: Int8, w: Int64): BigInt {
    if (w == 4)        {
            if (mu == 1)
            {
                return 6;
            }
            else
            {
                // mu == -1
                return BigInteger.valueOf(10) {
        ;
            }
    }
    else        {
            // For w <> 4, the values must be computed
            BigInteger[] us = getLucas(mu, w, false);
            BigInteger twoToW = ECConstants.ZERO.setBit(w);
            BigInteger u1invert = us[1].modInverse(twoToW);
            return us[0].shiftLeft(1).multiply(u1invert).mod(twoToW);
        }
    }

    static public func getSi(curve: ECCurve.AbstractF2m): Array<BigInt> {
    if (!curve.isKoblitz())        {
            throw new IllegalArgumentException("si is defined for Koblitz curves only") {
    }
    return getSi(curve.getFieldSize(), curve.getA().toBigInteger().intValue(), curve.getCofactor())
    }

    static public func getShiftsForCofactor(h: BigInt): Int64 {
    if (h != null)        {
            if (h == ECConstants.TWO)
            {
                return 1;
            }
            if (h == ECConstants.FOUR) {
        return 2;
            }
    }
    throw new IllegalArgumentException("h (Cofactor) must be 2 or 4")
    }

    static public func partModReduction(curve: ECCurve.AbstractF2m, k: BigInt, a: Int8, mu: Int8, c: Int8): ZTauElement {
    let m: Int64 = curve.getFieldSize()
    let s: Array<BigInt> = curve.getSi()
    // d0 = s[0] + mu*s[1]; mu is either 1 or -1
    r 1 or -1        BigInteger d0
    if (mu == 1)        {
            d0 = s[0].add(s[1]) {
    }
    else        {
            d0 = s[0].subtract(s[1]);
        }
    var vm: BigInt
    if (curve.isKoblitz())        {
            /*
             * Jerome A. Solinas, "Improved Algorithms for Arithmetic on Anomalous Binary Curves", (21).
             */
            vm = ECConstants.ONE.shiftLeft(m).add(ECConstants.ONE).subtract(
                curve.getOrder().multiply(curve.getCofactor())) {
    }
    else        {
            BigInteger[] v = getLucas(mu, m, true);
            vm = v[1];
        }
    let lambda0: SimpleBigDecimal = approximateDivisionByN(k, s[0], vm, a, m, c)
    let lambda1: SimpleBigDecimal = approximateDivisionByN(k, s[1], vm, a, m, c)
    let q: ZTauElement = round(lambda0, lambda1, mu)
    // r0 = n - d0*q0 - 2*s1*q1
    - 2*s1*q1        BigInteger r0 = k - d0 * q.u.subtract(            s[1].multiply(q.v).shiftLeft(1))
    // r1 = s1*q0 - s0*q1
    0 - s0*q1        BigInteger r1 = s[1].multiply(q.u).subtract(s[0].multiply(q.v))
    return ZTauElement(r0, r1)
    }

    static public func tauAdicWNaf(mu: Int8, lambda: ZTauElement, width: Int64, tw: Int64, alpha: Array<ZTauElement>): Array<Int8> {
    if (!(mu == 1 || mu == -1))        {
            throw new IllegalArgumentException("mu must be 1 or -1") {
    }
    let norm: BigInt = norm(mu, lambda)
    // Ceiling of log2 of the norm
    the norm         int log2Norm = norm.bitLength()
    // If length(TNAF) > 30, then length(TNAF) < log2Norm + 3.52
    (if(rm + 3.52        int maxLength = log2Norm > 30) { log2Norm + 4 + width } else { 34 + width })
    // The array holding the TNAF
    the TNAF        byte[] u = new byte[maxLength]
    let pow2Width: Int64 = 1 << width
    let pow2Mask: Int64 = pow2Width - 1
    let s: Int64 = 32 - width
    // Split lambda into two BigIntegers to simplify calculations
    culations        BigInteger R0 = lambda.u
    let R1: BigInt = lambda.v
    let uPos: Int64 = 0
    // while lambda <> (0, 0)
    <> (0, 0)        while (R0.bitLength() > 62 || R1.bitLength() > 62)        {
            if (R0.testBit(0))
            {
                int uVal = R0.intValue() + (R1.intValue() * tw);
                int alphaPos = uVal & pow2Mask;

                u[uPos] = (byte)((uVal << s) >> s);
                R0 = R0 - alpha[alphaPos].u;
                R1 = R1 - alpha[alphaPos].v;
            }

            ++uPos;

            BigInteger t = R0.shiftRight(1);
            if (mu == 1)
            {
                R0 = R1.append(t);
            }
            else // mu == -1
            {
                R0 = R1 - t;
            }
            R1 = -t;
        }
    let r0_64: Int64 = BigIntegers.longValueExact(R0)
    let r1_64: Int64 = BigIntegers.longValueExact(R1)
    // while lambda <> (0, 0)
    <> (0, 0)        while ((r0_64 | r1_64) != 0L)        {
            if ((r0_64 & 1L) != 0L)
            {
                int uVal = (int)r0_64 + ((int)r1_64 * tw);
                int alphaPos = uVal & pow2Mask;

                u[uPos] = (byte)((uVal << s) >> s);
                r0_64 -= alpha[alphaPos].u.intValue();
                r1_64 -= alpha[alphaPos].v.intValue();
            }

            ++uPos;

            long t_64 = r0_64 >> 1;
            if (mu == 1)
            {
                r0_64 = r1_64 + t_64;
            }
            else // mu == -1
            {
                r0_64 = r1_64 - t_64;
            }
            r1_64 = -t_64;
        }
    return u
    }

}