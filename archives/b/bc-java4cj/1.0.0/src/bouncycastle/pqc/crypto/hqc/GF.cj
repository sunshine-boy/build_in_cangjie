// GF.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.GF
// 模块: bouncycastle::pqc::crypto::hqc

class GF {

    static public func mod1(a: Int64): Int64 {
    return a + (a >>> 24)
    }

    static public func mod2(a: Int64): Int64 {
    return mod1(a - HQCParameters.GF_MUL_ORDER)
    }

    static public func mod(a: Int64): Int64 {
    return mod2((a & 0xFF) + (a >>> 8))
    }

}