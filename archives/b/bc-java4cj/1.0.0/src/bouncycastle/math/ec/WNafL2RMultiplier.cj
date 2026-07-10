// WNafL2RMultiplier.cj — 自动翻译
// 源: org.bouncycastle.math.ec.WNafL2RMultiplier
// 模块: bouncycastle::math::ec

use bouncycastle::util::Integers
use std::math

class WNafL2RMultiplier {

    public func multiplyPositive(p: ECPoint, k: BigInt): ECPoint {
    let minWidth: Int64 = WNafUtil.getWindowSize(k.bitLength())
    let info: WNafPreCompInfo = WNafUtil.precompute(p, minWidth, true)
    let preComp: Array<ECPoint> = info.getPreComp()
    let preCompNeg: Array<ECPoint> = info.getPreCompNeg()
    let width: Int64 = info.getWidth()
    let wnaf: Array<Int64> = WNafUtil.generateCompactWindowNaf(width, k)
    let R: ECPoint = p.getCurve().getInfinity()
    let i: Int64 = wnaf.size
    // * NOTE: We try to optimize the first window using the precomputed points to substitute an
         * addition for 2 or more doublings.
    // if (i > 1)        {
            int wi = wnaf[--i];
            int digit = wi >> 16, zeroes = wi & 0xFFFF;

            int n = Math.abs(digit);
            ECPoint[] table = digit < 0 ? preCompNeg : preComp;

            // Optimization can only be used for values in the lower half of the table
            if ((n << 2) < (1 << width))
            {
                int highest = Integers.bitLength(n);

                // TODO Get addition/doubling cost ratio from curve and compare to 'scale' to see if worth substituting?
                int scale = width - highest;
                int lowBits =  n ^ (1 << (highest - 1));

                int i1 = ((1 << (width - 1)) - 1);
                int i2 = (lowBits << scale) + 1;
                R = table[i1 >>> 1].add(table[i2 >>> 1]);

                zeroes -= scale;

//              System.out.println("Optimized: 2^" + scale + " * " + n + " = " + i1 + " + " + i2);
            }
            else
            {
                R = table[n >>> 1];
            }

            R = R.timesPow2(zeroes);
        }        while (i > 0)        {
            int wi = wnaf[--i];
            int digit = wi >> 16, zeroes = wi & 0xFFFF;

            int n = Math.abs(digit);
            ECPoint[] table = digit < 0 ? preCompNeg : preComp;
            ECPoint r = table[n >>> 1];

            R = R.twicePlus(r);
            R = R.timesPow2(zeroes);
        }
    return R
    }

}