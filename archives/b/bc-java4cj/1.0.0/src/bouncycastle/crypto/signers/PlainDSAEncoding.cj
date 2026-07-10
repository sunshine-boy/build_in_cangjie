// PlainDSAEncoding.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.PlainDSAEncoding
// 模块: bouncycastle::crypto::signers

use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math

class PlainDSAEncoding {

    public func encode(n: BigInt, r: BigInt, s: BigInt): Array<Int8> {
    let valueLength: Int64 = BigIntegers.getUnsignedByteLength(n)
    let result: Array<Int8> = Array<Int8>(valueLength * 2)
    encodeValue(n, r, result, 0, valueLength)
    encodeValue(n, s, result, valueLength, valueLength)
    return result
    }

    public func decode(n: BigInt, encoding: Array<Int8>): Array<BigInt> {
    let valueLength: Int64 = BigIntegers.getUnsignedByteLength(n)
    if (encoding.size != valueLength * 2)        {
            throw new IllegalArgumentException("Encoding has incorrect length") {
    }
    return new BigInteger[] {
            decodeValue(n, encoding, 0, valueLength),
            decodeValue(n, encoding, valueLength, valueLength),
        }
    }

    public func checkValue(n: BigInt, x: BigInt): BigInt {
    if (x.sign() < 0 || x.compareTo(n) >= 0)        {
            throw new IllegalArgumentException("Value out of range") {
    }
    return x
    }

    public func decodeValue(n: BigInt, buf: Array<Int8>, off: Int64, len: Int64): BigInt {
    let bs: Array<Int8> = Arrays.copyOfRange(buf, off, off + len)
    return checkValue(n, BigInt(1, bs))
    }

    public func encodeValue(n: BigInt, x: BigInt, buf: Array<Int8>, off: Int64, len: Int64) {
    let bs: Array<Int8> = checkValue(n, x).toByteArray()
    let bsOff: Int64 = max(0, bs.size - len)
    let bsLen: Int64 = bs.size - bsOff
    let pos: Int64 = len - bsLen
    buf.fill(off, off + pos, (byte)0)
    Array::copyOf(bs,  bsLen)
    }

}