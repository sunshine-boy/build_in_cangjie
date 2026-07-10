// Pack.cj — 自动翻译
// 源: org.bouncycastle.util.Pack
// 模块: bouncycastle::util

class Pack {

    static public func bigEndianToShort(bs: Array<Int8>, off: Int64): Int16 {
    let n: Int64 = (bs[off] & 0xff) << 8
    n |= (bs[++off] & 0xff)
    return n.toInt16()
    }

    static public func bigEndianToInt(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[off] << 24
    n |= (bs[++off] & 0xff) << 16
    n |= (bs[++off] & 0xff) << 8
    n |= (bs[++off] & 0xff)
    return n
    }

    static public func bigEndianToInt_High(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    return bigEndianToInt_Low(bs, off, len) << ((4 - len) << 3)
    }

    static public func bigEndianToInt_Low(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    //        assert 1 <= len && len <= 4;
    let result: Int64 = bs[off] & 0xFF
    for (i in 0..len) {
        result <<= 8
        result |= bs[off + i] & 0xFF
    }
    return result
    }

    static public func intToBigEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(4)
    intToBigEndian(n, bs, 0)
    return bs
    }

    static public func intToBigEndian_High(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    //        assert 1 <= len && len <= 4;
    let pos: Int64 = 24
    bs[off] = (byte)(n >>> pos)
    for (i in 0..len) {
        pos -= 8
        bs[off + i] = (byte)(n >>> pos)
    }
    }

    static public func intToBigEndian_Low(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    intToBigEndian_High(n << ((4 - len) << 3), bs, off, len)
    }

    static public func bigEndianToLong(bs: Array<Int8>, off: Int64): Int64 {
    let hi: Int64 = bigEndianToInt(bs, off)
    let lo: Int64 = bigEndianToInt(bs, off + 4)
    return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL)
    }

    static public func bigEndianToLong_High(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    return bigEndianToLong_Low(bs, off, len) << ((8 - len) << 3)
    }

    static public func bigEndianToLong_Low(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    //        assert 1 <= len && len <= 8;
    let result: Int64 = bs[off] & 0xFFL
    for (i in 0..len) {
        result <<= 8
        result |= bs[off + i] & 0xFFL
    }
    return result
    }

    static public func longToBigEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(8)
    longToBigEndian(n, bs, 0)
    return bs
    }

    static public func longToBigEndian_High(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    //        assert 1 <= len && len <= 8;
    let pos: Int64 = 56
    bs[off] = (byte)(n >>> pos)
    for (i in 0..len) {
        pos -= 8
        bs[off + i] = (byte)(n >>> pos)
    }
    }

    static public func longToBigEndian_Low(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    longToBigEndian_High(n << ((8 - len) << 3), bs, off, len)
    }

    static public func littleEndianToShort(bs: Array<Int8>, off: Int64): Int16 {
    let n: Int64 = bs[off] & 0xff
    n |= (bs[++off] & 0xff) << 8
    return n.toInt16()
    }

    static public func littleEndianToInt24(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[off] & 0xff
    n |= (bs[++off] & 0xff) << 8
    n |= (bs[++off] & 0xff) << 16
    return n
    }

    static public func littleEndianToInt(bs: Array<Int8>, off: Int64): Int64 {
    let n: Int64 = bs[off] & 0xff
    n |= (bs[++off] & 0xff) << 8
    n |= (bs[++off] & 0xff) << 16
    n |= bs[++off] << 24
    return n
    }

    static public func littleEndianToInt_High(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    return littleEndianToInt_Low(bs, off, len) << ((4 - len) << 3)
    }

    static public func littleEndianToInt_Low(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    //        assert 1 <= len && len <= 4;
    let result: Int64 = bs[off] & 0xff
    let pos: Int64 = 0
    for (i in 0..len) {
        pos += 8
        result |= (bs[off + i] & 0xff) << pos
    }
    return result
    }

    static public func shortToLittleEndian(n: Int16): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(2)
    shortToLittleEndian(n, bs, 0)
    return bs
    }

    static public func shortToBigEndian(n: Int16): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(2)
    shortToBigEndian(n, r, 0)
    return r
    }

    static public func intToLittleEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(4)
    intToLittleEndian(n, bs, 0)
    return bs
    }

    static public func intToLittleEndian_High(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    intToLittleEndian_Low(n >> ((4 - len) << 3), bs, off, len)
    }

    static public func intToLittleEndian_Low(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    //        assert 1 <= len && len <= 4;
    bs[off] = (byte)n
    for (i in 0..len) {
        n >>>= 8
        bs[off + i] = (byte)n
    }
    }

    static public func littleEndianToLong(bs: Array<Int8>, off: Int64): Int64 {
    let lo: Int64 = littleEndianToInt(bs, off)
    let hi: Int64 = littleEndianToInt(bs, off + 4)
    return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL)
    }

    static public func littleEndianToLong_High(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    return littleEndianToLong_Low(bs, off, len) << ((8 - len) << 3)
    }

    static public func littleEndianToLong_Low(bs: Array<Int8>, off: Int64, len: Int64): Int64 {
    //        assert 1 <= len && len <= 8;
    let result: Int64 = bs[off] & 0xFFL
    let pos: Int64 = 0
    for (i in 0..len) {
        pos += 8
        result |= (bs[off + i] & 0xFFL) << pos
    }
    return result
    }

    static public func longToLittleEndian(n: Int64): Array<Int8> {
    let bs: Array<Int8> = Array<Int8>(8)
    longToLittleEndian(n, bs, 0)
    return bs
    }

    static public func longToLittleEndian_High(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    longToLittleEndian_Low(n >>> ((8 - len) << 3), bs, off, len)
    }

    static public func longToLittleEndian_Low(n: Int64, bs: Array<Int8>, off: Int64, len: Int64) {
    //        assert 1 <= len && len <= 8;
    bs[off] = (byte)n
    for (i in 0..len) {
        n >>>= 8
        bs[off + i] = (byte)n
    }
    }

}