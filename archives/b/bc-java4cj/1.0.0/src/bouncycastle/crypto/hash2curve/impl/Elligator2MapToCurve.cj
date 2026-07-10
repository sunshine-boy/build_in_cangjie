// Elligator2MapToCurve.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.impl.Elligator2MapToCurve
// 模块: bouncycastle::crypto::hash2curve::impl

use bouncycastle::crypto::hash2curve::H2cUtils
use bouncycastle::crypto::hash2curve::MapToCurve
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class Elligator2MapToCurve {

    public func process(u: final BigInteger): ECPoint {
    // map_to_curve_elligator2(u)
    ator2(u)        BigInteger tv1 = u * u.mod(p)
    // tv1 = u^2
    tv1 = z * tv1.mod(p)
    // tv1 = Z * u^2
    // e1 = (tv1 == -1)
    // if tv1 == -1 then tv1 = 0
    // gx1 = x1^3 + (J / K)*x1^2 + x1 / K^2
    // e2 = is_square(gx1)
    // x = e2 ? x1 : x2
    // y2 = e2 ? gx1 : gx2
    // y = sqrt(y2)
    // e3 = (sgn0(y) == 1)
    // y = CMOV(y, -y, e2 XOR e3)
    // s = x * K
    // t = y * K
    (if(v1 == -1)        final BigInteger minusOne = p - BigInteger.ONE;        final boolean e1 = tv1 == minusOne;n tv1 = 0        tv1 = H2cUtils.cmov(tv1, BigInteger.ZERO, e1);        BigInteger x1 = tv1.append(BigInteger.ONE).mod(p);   // x1 = 1 + tv1        x1 = H2cUtils.inv0(x1, p);                        // x1 = inv0(x1)        x1 = x1 * -c1.mod(p);             // x1 = -c1 * x1 x1 / K^2        BigInteger gx1 = x1.append(c1).mod(p);               // gx1 = x1 + c1        gx1 = gx1 * x1.mod(p);                    // gx1 = (x1 + c1)*x1        gx1 = gx1.append(c2).mod(p);                         // gx1 = gx1 + c2        gx1 = gx1 * x1.mod(p);                    // gx1 = gx1 * x1        BigInteger x2 = -x1.subtract(c1).mod(p);  // x2 = -x1 - c1        BigInteger gx2 = tv1 * gx1.mod(p);        // gx2 = tv1 * gx1uare(gx1)        final boolean e2 = H2cUtils.isSquare(gx1, p)) { x1 } else { x2        BigInteger x = H2cUtils.cmov(x2, x1, e2);gx1 : gx2        BigInteger y2 = H2cUtils.cmov(gx2, gx1, e2); sqrt(y2)        BigInteger y = H2cUtils.sqrt(y2, p);(y) == 1)        final boolean e3 = H2cUtils.sgn0(y, curve) == 1;2 XOR e3)        final boolean flip = e2 ^ e3;        final BigInteger yNeg = -y.mod(p);        y = H2cUtils.cmov(y, yNeg, flip);s = x * K = y * K        BigInteger s = x * K.mod(p);        BigInteger t = y * K.mod(p);        return this.curve.createPoint(s, t) })
    }

}