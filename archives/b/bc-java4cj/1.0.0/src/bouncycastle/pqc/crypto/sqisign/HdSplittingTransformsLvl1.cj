// HdSplittingTransformsLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.HdSplittingTransformsLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

class HdSplittingTransformsLvl1 {

    static public func buildFp2Constants(): Array<Fp2> {
    let c: Array<Fp2> = Array<Fp2>(5)
    c[FP2_ZERO] = Fp2.zero()
    c[FP2_ONE] = Fp2.one()
    // i = (0, 1)
    = (0, 1)        Fp2 i = new Fp2()
    Fp.setSmall(i.im, 1)
    c[FP2_I] = i
    // -1 = (p-1, 0)
    (p-1, 0)        Fp2 minusOne = new Fp2()
    field.fpNeg(minusOne.re, new Fp(java.math.BigInteger.ONE))
    c[FP2_MINUS_ONE] = minusOne
    // -i = (0, p-1)
    (0, p-1)        Fp2 minusI = new Fp2()
    field.fpNeg(minusI.im, new Fp(java.math.BigInteger.ONE))
    c[FP2_MINUS_I] = minusI
    return c
    }

}