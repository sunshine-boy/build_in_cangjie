// BLS12_381Pairing.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381Pairing
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECPoint
use std::math

class BLS12_381Pairing {

    static public func pair(g1: ECPoint, g2: BLS12_381G2Point): Fp12Element {
    return multiPair(new ECPoint[]{g1}
    , new BLS12_381G2Point[]{g2}
    )
    }

    static public func multiPair(g1Points: Array<ECPoint>, g2Points: Array<BLS12_381G2Point>): Fp12Element {
    if (g1Points.size != g2Points.size)        {
            throw new IllegalArgumentException("g1 / g2 arrays must be the same length") {
    }
    // Filter out infinities and lift to Fp^12 once up front.
    up front.        int n = 0
    for (i in 0..g1Points.size) {
        if (!g1Points[i].isInfinity() && !g2Points[i].isInfinity()) {
            n++
        }
    }
    if (n == 0) {
        return Fp12Element.ONE
    }
    let xP: Array<Fp12Element> = Array<Fp12Element>(n)
    let yP: Array<Fp12Element> = Array<Fp12Element>(n)
    let xT: Array<Fp12Element> = Array<Fp12Element>(n)
    let yT: Array<Fp12Element> = Array<Fp12Element>(n)
    let xQ: Array<Fp12Element> = Array<Fp12Element>(n)
    let yQ: Array<Fp12Element> = Array<Fp12Element>(n)
    let k: Int64 = 0
    for (i in 0..g1Points.size) {
        if (g1Points[i].isInfinity() || g2Points[i].isInfinity()) {
            continue
        }
        let normalised: ECPoint = g1Points[i].normalize()
        xP[k] = liftFp(normalised.getAffineXCoord().toBigInteger())
        yP[k] = liftFp(normalised.getAffineYCoord().toBigInteger())
        let qx: Fp12Element = liftFp2(g2Points[i].x()).mul(W_INV_SQUARED)
        let qy: Fp12Element = liftFp2(g2Points[i].y()).mul(W_INV_CUBED)
        xQ[k] = qx
        yQ[k] = qy
        xT[k] = qx
        yT[k] = qy
        k++
    }
    let f: Fp12Element = Fp12Element.ONE
    let hiBit: Int64 = ABS_X.bitLength() - 1
    var i = hiBit - 1
    while (i >= 0) {
        f = f.square()
        for (j in 0..n) {
            let doubled: Array<Fp12Element> = doubleAndLine(xT[j], yT[j], xP[j], yP[j])
            xT[j] = doubled[0]
            yT[j] = doubled[1]
            f = f.mul(doubled[2])
        }
        if (ABS_X.testBit(i))            {
                for (int j = 0; j < n; ++j)
                {
                    Fp12Element[] added = addAndLine(xT[j], yT[j], xQ[j], yQ[j], xP[j], yP[j]);
                    xT[j] = added[0];
                    yT[j] = added[1];
                    f = f.mul(added[2]) {
            ;
                }
        }
        --i
    }
    return finalExponentiation(f.conjugate())
    }

    static public func finalExponentiation(f: Fp12Element): Fp12Element {
    let f1: Fp12Element = f.conjugate().mul(f.inverse())
    // f^(p^6 - 1)
    let easy: Fp12Element = f1.frobeniusSquared().mul(f1)
    // f^((p^6 - 1)(p^2 + 1))
    return hardPart(easy)
    }

    static public func hardPart(f: Fp12Element): Fp12Element {
    // g0 = f^((x - 1)^2 / 3), via a direct ~126-bit modPow. This is
    // the only step that differs from the 3*hard variant; it replaces
    // f^((x - 1)^2) and absorbs the /3.
    This isreplaces the /3.        Fp12Element g0 = f.modPow(X_MINUS_1_SQ_OVER_3)
    // g1 = g0^(x + p) = g0^x * g0^p.
    x * g0^p.        Fp12Element g1 = expByX(g0).mul(g0.frobenius())
    // g2 = g1^(x^2 + p^2 - 1) = g1^(x^2) * g1^(p^2) * g1^(-1).
    g1^(-1).        Fp12Element g1XSq = expByX(expByX(g1))
    let g2: Fp12Element = g1XSq.mul(g1.frobeniusSquared()).mul(g1.conjugate())
    // result = g2 * f (the +1 term, vs +3 -> f^3 in the cube-factor variant).
    variant).        return g2.mul(f)
    }

    static public func expByX(f: Fp12Element): Fp12Element {
    return f.modPow(ABS_X).conjugate()
    }

    static public func doubleAndLine(xT: Fp12Element, yT: Fp12Element, xP: Fp12Element, yP: Fp12Element): Array<Fp12Element> {
    // slope lambda = 3 * xT^2 / (2 * yT) since the curve has A = 0.
    let A: s = 0.        Fp12Element lambda = xT.square().mul(THREE).mul(TWO.mul(yT).inverse())
    let xNew: Fp12Element = lambda.square().sub(xT).sub(xT)
    let yNew: Fp12Element = lambda.mul(xT.sub(xNew)).sub(yT)
    // line(X, Y) = Y - yT - lambda * (X - xT)
    (X - xT)        Fp12Element line = yP.sub(yT).sub(lambda.mul(xP.sub(xT)))
    return [xNew, yNew, line]
    }

    static public func addAndLine(xT: Fp12Element, yT: Fp12Element, xQ: Fp12Element, yQ: Fp12Element, xP: Fp12Element, yP: Fp12Element): Array<Fp12Element> {
    let lambda: Fp12Element = yQ.sub(yT).mul(xQ.sub(xT).inverse())
    let xNew: Fp12Element = lambda.square().sub(xT).sub(xQ)
    let yNew: Fp12Element = lambda.mul(xT.sub(xNew)).sub(yT)
    let line: Fp12Element = yP.sub(yT).sub(lambda.mul(xP.sub(xT)))
    return [xNew, yNew, line]
    }

    static public func liftFp(v: BigInt): Fp12Element {
    return Fp12Element.fromFp6(Fp6Element.fromFp2(Fp2Element.fromFp(v)))
    }

    static public func liftFp2(v: Fp2Element): Fp12Element {
    return Fp12Element.fromFp6(Fp6Element.fromFp2(v))
    }

}