// Pack.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.Pack
// 模块: bouncycastle::crypto::util

class Pack {

    static public func bigEndianToInt(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[  off] << 24
    n |= (bs[++off] & 0xff) << 16
    n |= (bs[++off] & 0xff) << 8
    n |= (bs[++off] & 0xff)
    return n
    }

    static public func intToBigEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(4)
    intToBigEndian(n, bs, 0)
    return bs
    }

    static public func bigEndianToLong(bs: Array<Int8>, off: Int64): Int64 {
    let hi: Int64 = bigEndianToInt(bs, off)
    let lo: Int64 = bigEndianToInt(bs, off + 4)
    return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL)
    }

    static public func longToBigEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(8)
    longToBigEndian(n, bs, 0)
    return bs
    }

    static public func littleEndianToInt(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[  off] & 0xff
    n |= (bs[++off] & 0xff) << 8
    n |= (bs[++off] & 0xff) << 16
    n |= bs[++off] << 24
    return n
    }

    static public func intToLittleEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(4)
    intToLittleEndian(n, bs, 0)
    return bs
    }

    static public func littleEndianToLong(bs: Array<Int8>, off: Int64): Int64 {
    let lo: Int64 = littleEndianToInt(bs, off)
    let hi: Int64 = littleEndianToInt(bs, off + 4)
    return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL)
    }

    static public func longToLittleEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(8)
    longToLittleEndian(n, bs, 0)
    return bs
    }

}