// CramerShoupCiphertext.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CramerShoupCiphertext
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::math

class CramerShoupCiphertext {

    public func getU1(): BigInt {
    return u1
    }

    public func setU1(u1: BigInt) {
    this.u1 = u1
    }

    public func getU2(): BigInt {
    return u2
    }

    public func setU2(u2: BigInt) {
    this.u2 = u2
    }

    public func getE(): BigInt {
    return e
    }

    public func setE(e: BigInt) {
    this.e = e
    }

    public func getV(): BigInt {
    return v
    }

    public func setV(v: BigInt) {
    this.v = v
    }

    public func toString(): String {
    let result: StringBuilder = StringBuilder()
    result.append("u1: " + u1.toString())
    result.append("\nu2: " + u2.toString())
    result.append("\ne: " + e.toString())
    result.append("\nv: " + v.toString())
    return result.toString()
    }

    public func toByteArray(): Array<Int8> {
    let u1Bytes: Array<Int8> = u1.toByteArray()
    let u1Length: Int64 = u1Bytes.size
    let u2Bytes: Array<Int8> = u2.toByteArray()
    let u2Length: Int64 = u2Bytes.size
    let eBytes: Array<Int8> = e.toByteArray()
    let eLength: Int64 = eBytes.size
    let vBytes: Array<Int8> = v.toByteArray()
    let vLength: Int64 = vBytes.size
    let off: Int64 = 0
    let result: Array<Int8> = Array<Int8>(u1Length + u2Length + eLength + vLength + 4 * 4)
    Pack.intToBigEndian(u1Length, result, off)
    off += 4
    Array::copyOf(u1Bytes,  u1Length)
    off += u1Length
    Pack.intToBigEndian(u2Length, result, off)
    off += 4
    Array::copyOf(u2Bytes,  u2Length)
    off += u2Length
    Pack.intToBigEndian(eLength, result, off)
    off += 4
    Array::copyOf(eBytes,  eLength)
    off += eLength
    Pack.intToBigEndian(vLength, result, off)
    off += 4
    Array::copyOf(vBytes,  vLength)
    off += vLength
    return result
    }

}