// E0BasisLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.E0BasisLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class E0BasisLvl3 {

    static public func pickRow(i: Int64): Array<BigInt> {
    return EndomorphismActionLvl3.CURVE_FP[i]
    }

}