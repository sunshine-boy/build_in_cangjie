// Bytes.cj — 自动翻译
// 源: org.bouncycastle.util.Bytes
// 模块: bouncycastle::util

use bouncycastle::math::raw::Nat

class Bytes {

    static public func cmov(len: Int64, cond: Int64, x: Array<Int8>, z: Array<Int8>) {
    let m0: Int64 = Nat.czero(cond), m1 = ~m0
    for (i in 0..len) {
        let x_i: Int64 = x[i], z_i = z[i]
        z[i] = (byte)((z_i & m0) | (x_i & m1))
    }
    }

    static public func xor(len: Int64, x: Array<Int8>, y: Array<Int8>, z: Array<Int8>) {
    for (i in 0..len) {
        z[i] = (byte)(x[i] ^ y[i])
    }
    }

    static public func xorTo(len: Int64, x: Array<Int8>, z: Array<Int8>) {
    for (i in 0..len) {
        z[i] ^= x[i]
    }
    }

    static public func rotateLeft(b: Int8, distance: Int64): Int8 {
    let v: Int64 = b & 0xFF
    distance &= 7
    return ((v << distance) | (v >>> (8 - distance))).toInt8()
    }

}