// Utils.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.Utils
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::util::Integers

class Utils {

    static public func numBytes(numBits: Int64): Int64 {
    return (if((numBits == 0)) { 0 } else { ((numBits - 1) / 8 + 1) })
    }

    static public func ceil_log2(x: Int64): Int64 {
    if (x == 0) {
        return 0
    }
    return 32 - nlz(x - 1)
    }

    static public func nlz(x: Int64): Int64 {
    var n: Int64
    if (x == 0)        {
            return (32) {
    }
    n = 1
    if ((x >>> 16) == 0) {
        n = n + 16; x = x << 16
    }
    if ((x >>> 24) == 0) {
        n = n + 8;
            x = x << 8
    }
    if ((x >>> 28) == 0) {
        n = n + 4;
            x = x << 4
    }
    if ((x >>> 30) == 0) {
        n = n + 2;
            x = x << 2
    }
    n = n - (x >>> 31)
    return n
    }

    static public func parity(data: Array<Int8>, len: Int64): Int64 {
    let x: Int8 = data[0]
    for (i in 0..len) {
        x ^= data[i]
    }
    return Integers.bitCount(x & 0xFF) & 1
    }

    static public func parity16(x: Int64): Int64 {
    return Integers.bitCount(x & 0xFFFF) & 1
    }

    static public func parity32(x: Int64): Int64 {
    return Integers.bitCount(x) & 1
    }

    static public func setBitInWordArray(array: Array<Int64>, bitNumber: Int64, val: Int64) {
    setBit(array, bitNumber, val)
    }

    static public func getBitFromWordArray(array: Array<Int64>, bitNumber: Int64): Int64 {
    return getBit(array, bitNumber)
    }

    static public func getBit(array: Array<Int8>, bitNumber: Int64): Int8 {
    let arrayPos: Int64 = bitNumber >>> 3, bitPos = (bitNumber & 7) ^ 7
    return ((array[arrayPos] >>> bitPos) & 1).toInt8()
    }

    static public func getCrumbAligned(array: Array<Int8>, crumbNumber: Int64): Int8 {
    let arrayPos: Int64 = crumbNumber >>> 2, bitPos = ((crumbNumber << 1) & 6) ^ 6
    let b: Int64 = array[arrayPos] >>> bitPos.toInt64()
    return ((b & 1) << 1 | (b & 2) >> 1).toInt8()
    }

    static public func setBit(array: Array<Int8>, bitNumber: Int64, val: Int8) {
    let arrayPos: Int64 = bitNumber >>> 3, bitPos = (bitNumber & 7) ^ 7
    let t: Int64 = array[arrayPos]
    t &= ~(1 << bitPos)
    t |= (int)val << bitPos
    array[arrayPos] = (byte)t
    }

    static public func zeroTrailingBits(data: Array<Int64>, bitLength: Int64) {
    let partialWord: Int64 = bitLength & 31
    if (partialWord != 0)        {
            data[bitLength >>> 5] &= getTrailingBitsMask(bitLength) {
    }
    }

    static public func getTrailingBitsMask(bitLength: Int64): Int64 {
    let partialShift: Int64 = bitLength & ~7
    let mask: Int64 = ~(0xFFFFFFFF << partialShift)
    let partialByte: Int64 = bitLength & 7
    if (partialByte != 0)        {
            mask ^= ((0xFF00 >>> partialByte) & 0xFF) {
        << partialShift
    }
    return mask
    }

}