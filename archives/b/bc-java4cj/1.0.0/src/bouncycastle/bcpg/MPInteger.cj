// MPInteger.cj — 自动翻译
// 源: org.bouncycastle.bcpg.MPInteger
// 模块: bouncycastle::bcpg

use bouncycastle::util::BigIntegers
use std::io
use std::math

class MPInteger {

    public func getValue(): BigInt {
    return value
    }

    public func encode(out: BCPGOutputStream) {
    StreamUtil.write2OctetLength(out, value.bitLength())
    BigIntegers.writeUnsignedByteArray(out, value)
    }

    static public func readMPI(in: BCPGInputStream, validateLength: Bool): BigInt {
    let bitLength: Int64 = StreamUtil.read2OctetLength(in)
    let byteLength: Int64 = (bitLength + 7) / 8
    let bytes: Array<Int8> = Array<Int8>(byteLength)
    in.readFully(bytes)
    let n: BigInt = BigInt(1, bytes)
    if (validateLength && n.bitLength() != bitLength)        {
            throw new IOException("malformed MPI") {
    }
    return n
    }

}