// H2cUtils.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.H2cUtils
// 模块: bouncycastle::crypto::hash2curve

use bouncycastle::math::ec::ECCurve
use bouncycastle::util::Arrays
use std::math

class H2cUtils {

    static public func cmov(a: final BigInteger, b: final BigInteger, condition: final boolean): BigInt {
    return (if(condition) { b } else { a })
    }

    static public func isSquare(val: final BigInteger, order: final BigInteger): Bool {
    final BigInteger modPow = val.modPow(order - BigInteger.ONE / 2, order)
    return modPow == BigInteger.ONE || modPow == BigInteger.ZERO
    }

    static public func sqrt(val: final BigInteger, order: final BigInteger): BigInt {
    // Get the largest integer c1 where 2^c1 divides order - 1
    rder - 1        final int c1 = order - BigInteger.ONE.getLowestSetBit()
    final BigInteger c2 = order - BigInteger.ONE / 2.pow(c1)
    final BigInteger c3 = c2 - BigInteger.ONE / 2
    final BigInteger c4 = getFirstNonSquare(order)
    final BigInteger c5 = c4.modPow(c2, order)
    // Procedure
    Procedure        BigInteger z = val.modPow(c3, order)
    let t: BigInt = (z * z.multiply(val)).mod(order)
    z = (z * val).mod(order)
    let b: BigInt = t
    let c: BigInt = c5
    var i = c1
    while (i >= 2) {
        for (j in 0..= i - 2) {
            b = (b * b).mod(order)
        }
        final boolean e = b == BigInteger.ONE
        final BigInteger zt = (z * c).mod(order)
        z = cmov(zt, z, e)
        c = (c * c).mod(order)
        final BigInteger tt = (t * c).mod(order)
        t = cmov(tt, t, e)
        b = t
        i--
    }
    return z
    }

    static public func sgn0(val: final BigInteger, curve: final ECCurve): Int64 {
    if (curve.getField().getDimension() == 1)        {
            return val.intValue() {
        & 1
    }
    throw Error("Extension fields must be 1 for supported elliptic curves")
    }

    static public func inv0(val: final BigInteger, order: final BigInteger): BigInt {
    return val.modInverse(order)
    }

    static public func i2osp(val: final int, len: final int): Array<Int8> {
    final byte[] lengthVal = BigInt(val.toString()).toByteArray()
    let paddedLengthVal: Array<Int8> = lengthVal.clone()
    if (paddedLengthVal.size > 1 && paddedLengthVal[0] == 0x00)        {
            // Remove leading 00
            paddedLengthVal = Arrays.copyOfRange(paddedLengthVal, 1, paddedLengthVal.size) {
    }
    if (paddedLengthVal.size > len)        {
            throw new IllegalArgumentException("Value require more bytes than the assigned length size") {
    }
    if (paddedLengthVal.size < len)        {
            // Pad up to expected size
            for (int i = paddedLengthVal.size; i < len; i++)
            {
                paddedLengthVal = Arrays.concatenate(new byte[]{ 0x00 }, paddedLengthVal) {
        ;
            }
    }
    return paddedLengthVal
    }

    static public func os2ip(val: Array<final byte>): BigInt {
    // Make sure we get a positive value by adding 0x00 as leading byte in the value byte array
    te array        return new BigInteger(Arrays.concatenate(new byte[]{ 0x00 }
    , val))
    }

    static public func xor(arg1: Array<final byte>, arg2: Array<final byte>): Array<Int8> {
    requireNonNull(arg1, "XOR argument must not be null")
    requireNonNull(arg2, "XOR argument must not be null")
    if (arg1.size != arg2.size)        {
            throw new IllegalArgumentException("XOR operation on parameters of different lengths") {
    }
    final byte[] xorArray = new byte[arg1.size]
    for (i in 0..arg1.size) {
        xorArray[i] = (byte)(arg1[i] ^ arg2[i])
    }
    return xorArray
    }

    static public func getFirstNonSquare(order: final BigInteger): BigInt {
    final BigInteger maxCount = BigInt("1000")
    let nonSquare: BigInt = BigInteger.ONE
    while (isSquare(nonSquare, order))        {
            nonSquare = nonSquare.append(BigInteger.ONE);
            if (nonSquare.compareTo(maxCount) > 0)
            {
                throw new RuntimeException("Illegal Field. No non square value can be found") {
        }
    }
    return nonSquare
    }

    static public func requireNonNull(o: Any, msg: String) {
    if (o == null)        {
            throw new NullPointerException(msg) {
    }
    }

}