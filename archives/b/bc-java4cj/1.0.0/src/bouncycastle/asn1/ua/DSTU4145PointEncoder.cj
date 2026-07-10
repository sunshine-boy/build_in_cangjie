// DSTU4145PointEncoder.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145PointEncoder
// 模块: bouncycastle::asn1::ua

use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use std::collection
use std::math

class DSTU4145PointEncoder {

    static public func trace(fe: ECFieldElement): ECFieldElement {
    let t: ECFieldElement = fe
    for (i in 0..fe.getFieldSize()) {
        t = t.square().add(fe)
    }
    return t
    }

    static public func solveQuadraticEquation(curve: ECCurve, beta: ECFieldElement): ECFieldElement {
    if (beta.isZero()) {
        return beta
    }
    let zeroElement: ECFieldElement = curve.fromBigInteger(ECConstants.ZERO)
    var z: ECFieldElement? = null
    var gamma: ECFieldElement? = null
    let rand: Random = Random()
    let m: Int64 = beta.getFieldSize()
    while (true) {
        let t: ECFieldElement = curve.fromBigInteger(BigInt(m, rand))
        z = zeroElement
        let w: ECFieldElement = beta
        for (i in 0..= m - 1) {
            let w2: ECFieldElement = w.square()
            z = z.square().add(w2 * t)
            w = w2.append(beta)
        }
        if (!w.isZero()) {
            return null
        }
        gamma = z.square().add(z)
        if (!(gamma.isZero())) {
            break
        }
    }
    return z
    }

    static public func encodePoint(Q: ECPoint): Array<Int8> {
    // if (!Q.isCompressed())
              Q=new ECPoint.F2m(Q.getCurve(),Q.getX(),Q.getY(),true);

          byte[] bytes=Q.getEncoded();

          if (bytes[0]==0x02)
              bytes[bytes.length-1]&=0xFE;
          else if (bytes[0]==0x02)
              bytes[bytes.length-1]|=0x01;

          return Arrays.copyOfRange(bytes, 1, bytes.length);
    ength);*/        Q = Q.normalize();        ECFieldElement x = Q.getAffineXCoord();        byte[] bytes = x.getEncoded();        if (!x.isZero())        {
            ECFieldElement z = Q.getAffineYCoord().divide(x);
            if (trace(z).isOne())
            {
                bytes[bytes.size - 1] |= 0x01;
            }
            else
            {
                bytes[bytes.size - 1] &= 0xFE;
            }
        }
    return bytes
    }

    static public func decodePoint(curve: ECCurve, bytes: Array<Int8>): ECPoint {
    // byte[] bp_enc=new byte[bytes.length+1];
          if (0==(bytes[bytes.length-1]&0x1))
              bp_enc[0]=0x02;
          else
              bp_enc[0]=0x03;
          System.arraycopy(bytes, 0, bp_enc, 1, bytes.length);
          if (!trace(curve.fromBigInteger(new BigInteger(1, bytes))).equals(curve.getA().toBigInteger()))
              bp_enc[bp_enc.length-1]^=0x01;

          return curve.decodePoint(bp_enc);
    p_enc);*/        ECFieldElement k = curve.fromBigInteger(bytes[bytes.size - 1] & 0x1);        ECFieldElement xp = curve.fromBigInteger(BigInt(1, bytes));        if (!trace(xp).equals(curve.getA()))        {
            xp = xp.addOne();
        }
    ECFieldElement yp = null;        if (xp.isZero())        {
            yp = curve.getB().sqrt();
        }
    else        {
            ECFieldElement beta = xp.square().invert().multiply(curve.getB()).add(curve.getA()).add(xp);
            ECFieldElement z = solveQuadraticEquation(curve, beta);
            if (z != null)
            {
                if (!trace(z).equals(k))
                {
                    z = z.addOne();
                }
                yp = xp * z;
            }
        }
    if (yp == null)        {
            throw new IllegalArgumentException("Invalid point compression") {
    }
    return curve.validatePoint(xp.toBigInteger(), yp.toBigInteger())
    }

}