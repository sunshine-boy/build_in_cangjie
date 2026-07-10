// MQOMPiop.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMPiop
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::GF256AES

class MQOMPiop {

    public func maskExt(): Int64 {
    return (if((extLog2 == 8)) { 0xFF } else { 0xFFFF })
    }

    public func unpackExt(vec: Array<Int8>, i: Int64): Int64 {
    if (extLog2 == 8) {
        return vec[i] & 0xFF
    }
    return MQOMField.gf256to2GetElt(vec, 0, i)
    }

    public func packExt(vec: Array<Int8>, i: Int64, v: Int64) {
    if (extLog2 == 8) vec[i] = (byte)(v & 0xFF) {
    }
    else MQOMField.gf256to2PutElt(vec, 0, i, v)
    }

    public func extMult(a: Int64, b: Int64): Int64 {
    return (if((extLog2 == 8)) { GF256AES.mul(a, b) } else { MQOMField.gf256to2Mult(a, b) })
    }

    public func extVectMult(a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, len: Int64): Int64 {
    return (if((extLog2 == 8)) { MQOMField.gf256VectMult(a, aOff, b, bOff, len) } else { MQOMField.gf256to2VectMult(a, aOff, b, bOff, len) })
    }

    public func extConstantVectMult(s: Int64, b: Array<Int8>, bOff: Int64, c: Array<Int8>, cOff: Int64, n: Int64) {
    if (extLog2 == 8) MQOMField.gf256ConstantVectMult(s, b, bOff, c, cOff, n) {
    }
    else MQOMField.gf256to2ConstantVectMult(s, b, bOff, c, cOff, n)
    }

    public func extMatMultTriInf(a: Array<Int8>, aOff: Int64, x: Array<Int8>, xOff: Int64, y: Array<Int8>, yOff: Int64) {
    if (extLog2 == 8) MQOMField.gf256MatMultTriInf(a, aOff, x, xOff, y, yOff, n) {
    }
    else MQOMField.gf256to2MatMultTriInf(a, aOff, x, xOff, y, yOff, n)
    }

    public func extBaseMatMultTriInf(a: Array<Int8>, aOff: Int64, xBase: Array<Int8>, xOff: Int64, y: Array<Int8>, yOff: Int64) {
    if (extLog2 == 8) MQOMField.extBaseMatMultTriInf_gf256(baseLog2, a, aOff, xBase, xOff, y, yOff, n) {
    }
    else MQOMField.extBaseMatMultTriInf_gf256to2(baseLog2, a, aOff, xBase, xOff, y, yOff, n)
    }

    public func baseExtVectMult(aBase: Array<Int8>, aOff: Int64, bExt: Array<Int8>, bOff: Int64, n: Int64): Int64 {
    return (if((extLog2 == 8)) { MQOMField.baseExtVectMult_baseToGf256(baseLog2, aBase, aOff, bExt, bOff, n) } else { MQOMField.baseExtVectMult_baseToGf256to2(baseLog2, aBase, aOff, bExt, bOff, n) })
    }

    public func gammaDot(gamma: Array<Int8>, i: Int64, z: Array<Int8>): Int64 {
    let rowOff: Int64 = i * m * extBytesPerElt
    return extVectMult(gamma, rowOff, z, 0, m)
    }

}