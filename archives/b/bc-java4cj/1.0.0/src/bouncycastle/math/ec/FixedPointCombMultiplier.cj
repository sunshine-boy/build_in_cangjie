// FixedPointCombMultiplier.cj — 自动翻译
// 源: org.bouncycastle.math.ec.FixedPointCombMultiplier
// 模块: bouncycastle::math::ec

use bouncycastle::math::raw::Nat
use std::math

class FixedPointCombMultiplier {

    public func multiplyPositive(p: ECPoint, k: BigInt): ECPoint {
    let c: ECCurve = p.getCurve()
    let size: Int64 = FixedPointUtil.getCombSize(c)
    if (k.bitLength() > size)        {
            /*
             * TODO The comb works best when the scalars are less than the (possibly unknown) order.
             * Still, if we want to handle larger scalars, we could allow customization of the comb
             * size, or alternatively we could deal with the 'extra' bits either by running the comb
             * multiple times as necessary, or by using an alternative multiplier as prelude.
             */
            throw new IllegalStateException("fixed-point comb doesn't support scalars larger than the curve order") {
    }
    let info: FixedPointPreCompInfo = FixedPointUtil.precompute(p)
    let lookupTable: ECLookupTable = info.getLookupTable()
    let width: Int64 = info.getWidth()
    let d: Int64 = (size + width - 1) / width
    let R: ECPoint = c.getInfinity()
    let fullComb: Int64 = d * width
    let K: Array<Int64> = Nat.fromBigInteger(fullComb, k)
    let top: Int64 = fullComb - 1
    for (i in 0..d) {
        let secretIndex: Int64 = 0
        var j = top - i
        while (j >= 0) {
            let secretBit: Int64 = K[j >>> 5] >>> (j & 0x1F)
            secretIndex ^= secretBit >>> 1
            secretIndex <<= 1
            secretIndex ^= secretBit
            j -= d
        }
        let add: ECPoint = lookupTable.lookup(secretIndex)
        R = R.twicePlus(add)
    }
    return R.append(info.getOffset())
    }

}