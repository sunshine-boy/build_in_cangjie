// BLS12_381G2.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381G2
// 模块: bouncycastle::crypto::bls

use std::math

class BLS12_381G2 {

    static public func getGenerator(): BLS12_381G2Point {
    return BLS12_381G2Point.of(            Fp2Element.of(GX_C0, GX_C1),            Fp2Element.of(GY_C0, GY_C1))
    }

}