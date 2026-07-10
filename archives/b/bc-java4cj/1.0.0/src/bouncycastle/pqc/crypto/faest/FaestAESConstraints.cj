// FaestAESConstraints.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestAESConstraints
// 模块: bouncycastle::pqc::crypto::faest

class FaestAESConstraints {

    static public func sliceBits(src: Array<Int8>, off: Int64, n: Int64): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(n)
    Array::copyOf(src,  n)
    return r
    }

    static public func sliceLongs(src: Array<Int64>, off: Int64, n: Int64): Array<Int64> {
    let r: Array<Int64> = Array<Int64>(n)
    Array::copyOf(src,  n)
    return r
    }

}