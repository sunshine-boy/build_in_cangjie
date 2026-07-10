// GOST3413CipherUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.GOST3413CipherUtil
// 模块: bouncycastle::crypto::modes

use bouncycastle::util::Arrays

class GOST3413CipherUtil {

    static public func MSB(from: Array<Int8>, size: Int64): Array<Int8> {
    return Array::copyOf(from, size)
    }

    static public func LSB(from: Array<Int8>, size: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(size)
    Array::copyOf(from,  size)
    return result
    }

    static public func sum(in: Array<Int8>, gamma: Array<Int8>): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(in.size)
    for (i in 0..in.size) {
        out[i] = (byte)(in[i] ^ gamma[i])
    }
    return out
    }

    static public func copyFromInput(input: Array<Int8>, size: Int64, offset: Int64): Array<Int8> {
    if (input.size < (size + offset)) {
        size = input.size - offset
    }
    let newIn: Array<Int8> = Array<Int8>(size)
    Array::copyOf(input,  size)
    return newIn
    }

}