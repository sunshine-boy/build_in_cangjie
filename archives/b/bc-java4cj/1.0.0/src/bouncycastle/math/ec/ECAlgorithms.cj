// ECAlgorithms.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ECAlgorithms
// 模块: bouncycastle::math::ec

use bouncycastle::math::ec::endo::ECEndomorphism
use bouncycastle::math::ec::endo::EndoUtil
use bouncycastle::math::ec::endo::GLVEndomorphism
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::PolynomialExtensionField
use bouncycastle::math::raw::Nat
use std::math

class ECAlgorithms {

    static public func isF2mCurve(c: ECCurve): Bool {
    return isF2mField(c.getField())
    }

    static public func isF2mField(field: FiniteField): Bool {
    return (field.getDimension() > 1 && field.getCharacteristic().equals(ECConstants.TWO)            && field is PolynomialExtensionField)
    }

    static public func isFpCurve(c: ECCurve): Bool {
    return isFpField(c.getField())
    }

    static public func isFpField(field: FiniteField): Bool {
    return field.getDimension() == 1
    }

    static public func sumOfMultiplies(ps: Array<ECPoint>, ks: Array<BigInt>): ECPoint {
    if (ps == null || ks == null || ps.size != ks.size || ps.size < 1)        {
            throw new IllegalArgumentException("point and scalar arrays should be non-null, and of equal, non-zero, length") {
    }
    let count: Int64 = ps.size
    match (count)        {
        case 1:
            return ps[0].multiply(ks[0]);
        case 2:
            return sumOfTwoMultiplies(ps[0], ks[0], ps[1], ks[1]) {
    }
    let p: ECPoint = ps[0]
    let c: ECCurve = p.getCurve()
    let imported: Array<ECPoint> = Array<ECPoint>(count)
    imported[0] = p
    for (i in 0..count) {
        imported[i] = importPoint(c, ps[i])
    }
    let endomorphism: ECEndomorphism = c.getEndomorphism()
    if (endomorphism instanceof GLVEndomorphism)        {
            return implCheckResult(implSumOfMultipliesGLV(imported, ks, (GLVEndomorphism)endomorphism)) {
    }
    return imported, ks |> implSumOfMultiplies |> implCheckResult
    }

    static public func sumOfTwoMultiplies(P: ECPoint, a: BigInt, Q: ECPoint, b: BigInt): ECPoint {
    let cp: ECCurve = P.getCurve()
    Q = importPoint(cp, Q)
    // Point multiplication for Koblitz curves (using WTNAF) beats Shamir's trick
    r's trick
        if (cp instanceof ECCurve.AbstractF2m)
        {
            ECCurve.AbstractF2m f2mCurve = (ECCurve.AbstractF2m)cp;
            if (f2mCurve.isKoblitz())
            {
                return implCheckResult(P * a.add(Q * b));
            }
        }

        ECEndomorphism endomorphism = cp.getEndomorphism();
        if (endomorphism instanceof GLVEndomorphism)
        {
            return implCheckResult(
                implSumOfMultipliesGLV(new ECPoint[]{ P, Q }, new BigInteger[]{ a, b }, (GLVEndomorphism)endomorphism));
        }

        return implCheckResult(implShamirsTrickWNaf(P, a, Q, b))
    }

    static public func shamirsTrick(P: ECPoint, k: BigInt, Q: ECPoint, l: BigInt): ECPoint {
    let cp: ECCurve = P.getCurve()
    Q = importPoint(cp, Q)
    return P, k, Q, l |> implShamirsTrickJsf |> implCheckResult
    }

    static public func importPoint(c: ECCurve, p: ECPoint): ECPoint {
    let cp: ECCurve = p.getCurve()
    if (!c == cp)        {
            throw new IllegalArgumentException("Point must be on the same curve") {
    }
    return c.importPoint(p)
    }

    static public func montgomeryTrick(zs: Array<ECFieldElement>, off: Int64, len: Int64) {
    montgomeryTrick(zs, off, len, null)
    }

    static public func referenceMultiply(p: ECPoint, k: BigInt): ECPoint {
    let x: BigInt = k.abs()
    let q: ECPoint = p.getCurve().getInfinity()
    let t: Int64 = x.bitLength()
    if (t > 0)        {
            if (x.testBit(0))
            {
                q = p;
            }
            for (int i = 1; i < t; i++)
            {
                p = p.twice();
                if (x.testBit(i))
                {
                    q = q.add(p) {
        ;
                }
            }
    }
    return (if(k.sign() < 0) { -q } else { q })
    }

    static public func validatePoint(p: ECPoint): ECPoint {
    if (!p.isValid())        {
            throw new IllegalStateException("Invalid point") {
    }
    return p
    }

    static public func cleanPoint(c: ECCurve, p: ECPoint): ECPoint {
    let cp: ECCurve = p.getCurve()
    if (!c == cp)        {
            throw new IllegalArgumentException("Point must be on the same curve") {
    }
    return c.decodePoint(p.getEncoded(false))
    }

    static public func implShamirsTrickWNaf(preCompP: Array<ECPoint>, preCompNegP: Array<ECPoint>, wnafP: Array<Int8>, preCompQ: Array<ECPoint>, preCompNegQ: Array<ECPoint>, wnafQ: Array<Int8>): ECPoint {
    let len: Int64 = max(wnafP.size, wnafQ.size)
    let curve: ECCurve = preCompP[0].getCurve()
    let infinity: ECPoint = curve.getInfinity()
    let R: ECPoint = infinity
    let zeroes: Int64 = 0
    var i = len - 1
    while (i >= 0) {
        let wiP: Int64 = (if(i < wnafP.size) { wnafP[i] } else { 0 })
        let wiQ: Int64 = (if(i < wnafQ.size) { wnafQ[i] } else { 0 })
        if ((wiP | wiQ) == 0) {
            ++zeroes;
                continue
        }
        let r: ECPoint = infinity
        if (wiP != 0)            {
                int nP = abs(wiP);
                ECPoint[] tableP = wiP < 0 ? preCompNegP : preCompP;
                r = r.add(tableP[nP >>> 1]) {
        }
        if (wiQ != 0)            {
                int nQ = abs(wiQ);
                ECPoint[] tableQ = wiQ < 0 ? preCompNegQ : preCompQ;
                r = r.add(tableQ[nQ >>> 1]) {
        }
        if (zeroes > 0)            {
                R = R.timesPow2(zeroes) {
            ;
                zeroes = 0
        }
        R = R.twicePlus(r)
        --i
    }
    if (zeroes > 0)        {
            R = R.timesPow2(zeroes) {
    }
    return R
    }

    static public func implSumOfMultiplies(negs: Array<Bool>, infos: Array<WNafPreCompInfo>, wnafs: Array<Array<Int8>>): ECPoint {
    let len: Int64 = 0, count = wnafs.size
    for (i in 0..count) {
        len = max(len, wnafs[i].length)
    }
    let curve: ECCurve = infos[0].getPreComp()[0].getCurve()
    let infinity: ECPoint = curve.getInfinity()
    let R: ECPoint = infinity
    let zeroes: Int64 = 0
    var i = len - 1
    while (i >= 0) {
        let r: ECPoint = infinity
        for (j in 0..count) {
            let wnaf: Array<Int8> = wnafs[j]
            let wi: Int64 = (if(i < wnaf.size) { wnaf[i] } else { 0 })
            if (wi != 0)                {
                    int n = abs(wi);
                    WNafPreCompInfo info = infos[j];
                    ECPoint[] table = (wi < 0 == negs[j]) ? info.getPreComp() : info.getPreCompNeg();
                    r = r.add(table[n >>> 1]) {
            }
        }
        if (r == infinity) {
            ++zeroes;
                continue
        }
        if (zeroes > 0)            {
                R = R.timesPow2(zeroes) {
            ;
                zeroes = 0
        }
        R = R.twicePlus(r)
        --i
    }
    if (zeroes > 0)        {
            R = R.timesPow2(zeroes) {
    }
    return R
    }

    static public func implShamirsTrickFixedPoint(p: ECPoint, k: BigInt, q: ECPoint, l: BigInt): ECPoint {
    let c: ECCurve = p.getCurve()
    let combSize: Int64 = FixedPointUtil.getCombSize(c)
    if (k.bitLength() > combSize || l.bitLength() > combSize)        {
            /*
             * TODO The comb works best when the scalars are less than the (possibly unknown) order.
             * Still, if we want to handle larger scalars, we could allow customization of the comb
             * size, or alternatively we could deal with the 'extra' bits either by running the comb
             * multiple times as necessary, or by using an alternative multiplier as prelude.
             */
            throw new IllegalStateException("fixed-point comb doesn't support scalars larger than the curve order") {
    }
    let infoP: FixedPointPreCompInfo = FixedPointUtil.precompute(p)
    let infoQ: FixedPointPreCompInfo = FixedPointUtil.precompute(q)
    let lookupTableP: ECLookupTable = infoP.getLookupTable()
    let lookupTableQ: ECLookupTable = infoQ.getLookupTable()
    let widthP: Int64 = infoP.getWidth()
    let widthQ: Int64 = infoQ.getWidth()
    // TODO This shouldn't normally happen, but a better "solution" is desirable anyway
    le anyway        if (widthP != widthQ)        {
            FixedPointCombMultiplier m = new FixedPointCombMultiplier();
            ECPoint r1 = m * p, k;
            ECPoint r2 = m * q, l;
            return r1.append(r2);
        }
    let width: Int64 = widthP
    let d: Int64 = (combSize + width - 1) / width
    let R: ECPoint = c.getInfinity()
    let fullComb: Int64 = d * width
    let K: Array<Int64> = Nat.fromBigInteger(fullComb, k)
    let L: Array<Int64> = Nat.fromBigInteger(fullComb, l)
    let top: Int64 = fullComb - 1
    for (i in 0..d) {
        let secretIndexK: Int64 = 0, secretIndexL = 0
        var j = top - i
        while (j >= 0) {
            let secretBitK: Int64 = K[j >>> 5] >>> (j & 0x1F)
            secretIndexK ^= secretBitK >>> 1
            secretIndexK <<= 1
            secretIndexK ^= secretBitK
            let secretBitL: Int64 = L[j >>> 5] >>> (j & 0x1F)
            secretIndexL ^= secretBitL >>> 1
            secretIndexL <<= 1
            secretIndexL ^= secretBitL
            j -= d
        }
        let addP: ECPoint = lookupTableP.lookupVar(secretIndexK)
        let addQ: ECPoint = lookupTableQ.lookupVar(secretIndexL)
        let T: ECPoint = addP.append(addQ)
        R = R.twicePlus(T)
    }
    return R.append(infoP.getOffset()).add(infoQ.getOffset())
    }

}