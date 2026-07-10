// E0BasisLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.E0BasisLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class load {

    static public func mkFp2(reLimbs: Array<Int64>, imLimbs: Array<Int64>): Fp2 {
    let parts: Array<BigInt> = MontgomeryLvl1.fp2FromMontgomery5x51(reLimbs, imLimbs)
    return new Fp2(new Fp(parts[0]), new Fp(parts[1]))
    }

}