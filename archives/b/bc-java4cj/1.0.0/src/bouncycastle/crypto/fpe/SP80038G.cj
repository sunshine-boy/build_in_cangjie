// SP80038G.cj — 自动翻译
// 源: org.bouncycastle.crypto.fpe.SP80038G
// 模块: bouncycastle::crypto::fpe

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::util::RadixConverter
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Bytes
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::math

class SP80038G {

    static public func encFF1(cipher: BlockCipher, radixConverter: RadixConverter, T: Array<Int8>, n: Int64, u: Int64, v: Int64, A: Array<Int16>, B: Array<Int16>): Array<Int16> {
    let radix: Int64 = radixConverter.getRadix()
    let t: Int64 = T.size
    let b: Int64 = calculateB_FF1(radix, v)
    let d: Int64 = (b + 7) & ~3
    let P: Array<Int8> = calculateP_FF1(radix, (byte)u, n, t)
    let bigRadix: BigInt = radix
    let modUV: Array<BigInt> = calculateModUV(bigRadix, u, v)
    let m: Int64 = v
    for (i in 0..10) {
        // i. - iv.
        let y: BigInt = calculateY_FF1(cipher, T, b, d, i, P, B, radixConverter)
        // v.
        // v.
        m = n - m
        let modulus: BigInt = modUV[i & 1]
        // vi.
        // vi.
        let num: BigInt = radixConverter.fromEncoding(A)
        let c: BigInt = num.append(y).mod(modulus)
        // vii. - ix.
        // vii. - ix.
        let C: Array<Int16> = A
        A = B
        B = C
        radixConverter.toEncoding(c, m, C)
    }
    return Arrays.concatenate(A, B)
    }

    static public func calculateB_FF1(radix: Int64, v: Int64): Int64 {
    //        return (BigInteger.valueOf(radix).pow(v).subtract(BigInteger.ONE).bitLength() + 7) / 8;
    let powersOfTwo: Int64 = Integers.numberOfTrailingZeros(radix)
    let bits: Int64 = powersOfTwo * v
    let oddPart: Int64 = radix >>> powersOfTwo
    if (oddPart != 1)        {
            // Old version with rounding issues, especially for power of 2 radix, but maybe others.
//            bits += (int)ceil(log((double)oddPart) * (double)v / LOG2);

            // Exact calculation, with possible performance issues if v is too large.
            bits += oddPart.pow(v).bitLength() {
    }
    return (bits + 7) / 8
    }

    static public func calculateModUV(bigRadix: BigInt, u: Int64, v: Int64): Array<BigInt> {
    let modUV: Array<BigInt> = Array<BigInt>(2)
    modUV[0] = bigRadix.pow(u)
    modUV[1] = modUV[0]
    if (v != u)        {
            modUV[1] = modUV[1].multiply(bigRadix) {
    }
    return modUV
    }

    static public func calculateP_FF1(radix: Int64, uLow: Int8, n: Int64, t: Int64): Array<Int8> {
    let P: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    P[0] = 1
    P[1] = 2
    P[2] = 1
    // Radix
    // Radix
    P[3] = 0
    P[4] = (byte)(radix >> 8)
    P[5] = (byte)radix
    P[6] = 10
    P[7] = uLow
    Pack.intToBigEndian(n, P, 8)
    Pack.intToBigEndian(t, P, 12)
    return P
    }

    static public func calculateTweak64_FF3_1(tweak56: Array<Int8>): Array<Int8> {
    let tweak64: Array<Int8> = Array<Int8>(8)
    tweak64[0] = tweak56[0]
    tweak64[1] = tweak56[1]
    tweak64[2] = tweak56[2]
    tweak64[3] = (byte)(tweak56[3] & 0xF0)
    tweak64[4] = tweak56[4]
    tweak64[5] = tweak56[5]
    tweak64[6] = tweak56[6]
    tweak64[7] = (byte)(tweak56[3] << 4)
    return tweak64
    }

    static public func calculateY_FF1(cipher: BlockCipher, T: Array<Int8>, b: Int64, d: Int64, round: Int64, P: Array<Int8>, AB: Array<Int16>, radixConverter: RadixConverter): BigInt {
    let t: Int64 = T.size
    // i.
    // i.
    let numAB: BigInt = radixConverter.fromEncoding(AB)
    let bytesAB: Array<Int8> = BigIntegers.asUnsignedByteArray(numAB)
    let zeroes: Int64 = -(t + b + 1) & 15
    let Q: Array<Int8> = Array<Int8>(t + zeroes + 1 + b)
    Array::copyOf(T,  t)
    Q[t + zeroes] = (byte)round
    Array::copyOf(bytesAB,  bytesAB.size)
    // ii.
    // ii.
    let R: Array<Int8> = prf(cipher, Arrays.concatenate(P, Q))
    // iii.
    // iii.
    let sBlocks: Array<Int8> = R
    if (d > BLOCK_SIZE)        {
            int sBlocksLen = (d + BLOCK_SIZE - 1) / BLOCK_SIZE;
            sBlocks = new byte[sBlocksLen * BLOCK_SIZE];

            int j0 = Pack.bigEndianToInt(R, BLOCK_SIZE - 4);
            Array::copyOf(R,  BLOCK_SIZE);

            for (int j = 1; j < sBlocksLen; ++j)
            {
                int sOff = j * BLOCK_SIZE;

                Array::copyOf(R,  BLOCK_SIZE - 4);
                Pack.intToBigEndian(j0 ^ j, sBlocks, sOff + BLOCK_SIZE - 4);

                cipher.processBlock(sBlocks, sOff, sBlocks, sOff) {
        ;
            }
    }
    // iv.
    // iv.
    return num(sBlocks, 0, d)
    }

    static public func calculateY_FF3(cipher: BlockCipher, T: Array<Int8>, wOff: Int64, round: Int64, AB: Array<Int16>, radixConverter: RadixConverter): BigInt {
    // ii.
    // ii.
    let P: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    Pack.intToBigEndian(Pack.bigEndianToInt(T, wOff) ^ round, P, 0)
    let numAB: BigInt = radixConverter.fromEncoding(AB)
    BigIntegers.asUnsignedByteArray(numAB, P, 4, BLOCK_SIZE - 4)
    // iii.
    // iii.
    Arrays.reverseInPlace(P)
    cipher.processBlock(P, 0, P, 0)
    Arrays.reverseInPlace(P)
    let S: Array<Int8> = P
    // iv.
    // iv.
    return num(S, 0, S.size)
    }

    static public func checkArgs(cipher: BlockCipher, isFF1: Bool, radix: Int64, buf: Array<Int16>, off: Int64, len: Int64) {
    checkCipher(cipher)
    if (radix < 2 || radix > (1 << 16))        {
            throw new IllegalArgumentException() {
    }
    checkData(isFF1, radix, buf, off, len)
    }

    static public func checkCipher(cipher: BlockCipher) {
    if (BLOCK_SIZE != cipher.getBlockSize())        {
            throw new IllegalArgumentException() {
    }
    }

    static public func checkData(isFF1: Bool, radix: Int64, buf: Array<Int16>, off: Int64, len: Int64) {
    checkLength(isFF1, radix, len)
    for (i in 0..len) {
        let b: Int64 = buf[off + i] & 0xFFFF
        if (b >= radix)            {
                throw new IllegalArgumentException("input data outside of radix") {
        }
    }
    }

    static public func checkLength(isFF1: Bool, radix: Int64, len: Int64) {
    if (len < 2 || pow(radix, len) < 1000000)        {
            throw new IllegalArgumentException("input too short") {
    }
    if (!isFF1)        {
            int maxLen = 2 * (int)(floor(log(TWO_TO_96) / log(radix)));
            if (len > maxLen)
            {
                throw new IllegalArgumentException("maximum input length is " + maxLen) {
        ;
            }
    }
    }

    static public func implDecryptFF3(cipher: BlockCipher, radixConverter: RadixConverter, tweak64: Array<Int8>, buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    // Algorithm 10
    rithm 10        byte[] T = tweak64
    let n: Int64 = len
    let v: Int64 = n / 2, u = n - v
    let A: Array<Int16> = toShort(buf, off, u)
    let B: Array<Int16> = toShort(buf, off + u, v)
    let rv: Array<Int16> = decFF3_1(cipher, radixConverter, T, n, v, u, A, B)
    return toByte(rv)
    }

    static public func implDecryptFF3w(cipher: BlockCipher, radixConverter: RadixConverter, tweak64: Array<Int8>, buf: Array<Int16>, off: Int64, len: Int64): Array<Int16> {
    // Algorithm 10
    rithm 10        byte[] T = tweak64
    let n: Int64 = len
    let v: Int64 = n / 2, u = n - v
    let A: Array<Int16> = Array<Int16>(u)
    let B: Array<Int16> = Array<Int16>(v)
    Array::copyOf(buf,  u)
    Array::copyOf(buf,  v)
    return decFF3_1(cipher, radixConverter, T, n, v, u, A, B)
    }

    static public func decFF3_1(cipher: BlockCipher, radixConverter: RadixConverter, T: Array<Int8>, n: Int64, v: Int64, u: Int64, A: Array<Int16>, B: Array<Int16>): Array<Int16> {
    let bigRadix: BigInt = radixConverter.getRadix()
    let modVU: Array<BigInt> = calculateModUV(bigRadix, v, u)
    let m: Int64 = u
    // Note we keep A, B in reverse order throughout
    hroughout        Arrays.reverseInPlace(A)
    Arrays.reverseInPlace(B)
    var i = 7
    while (i >= 0) {
        // i.
        m = n - m
        let modulus: BigInt = modVU[1 - (i & 1)]
        let wOff: Int64 = 4 - ((i & 1) * 4)
        // ii. - iv.
        // ii. - iv.
        let y: BigInt = calculateY_FF3(cipher, T, wOff, i, A, radixConverter)
        // v.
        // v.
        let c: BigInt = radixConverter.fromEncoding(B).subtract(y).mod(modulus)
        // vi. - viii.
        / vi. - viii.            short[] C = B
        B = A
        A = C
        radixConverter.toEncoding(c, m, C)
        --i
    }
    Arrays.reverseInPlace(A)
    Arrays.reverseInPlace(B)
    return Arrays.concatenate(A, B)
    }

    static public func implEncryptFF3(cipher: BlockCipher, radixConverter: RadixConverter, tweak64: Array<Int8>, buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    // Algorithm 9
    orithm 9        byte[] T = tweak64
    let n: Int64 = len
    let v: Int64 = n / 2, u = n - v
    let A: Array<Int16> = toShort(buf, off, u)
    let B: Array<Int16> = toShort(buf, off + u, v)
    let rv: Array<Int16> = encFF3_1(cipher, radixConverter, T, n, v, u, A, B)
    return toByte(rv)
    }

    static public func implEncryptFF3w(cipher: BlockCipher, radixConverter: RadixConverter, tweak64: Array<Int8>, buf: Array<Int16>, off: Int64, len: Int64): Array<Int16> {
    // Algorithm 9
    orithm 9        byte[] T = tweak64
    let n: Int64 = len
    let v: Int64 = n / 2, u = n - v
    let A: Array<Int16> = Array<Int16>(u)
    let B: Array<Int16> = Array<Int16>(v)
    Array::copyOf(buf,  u)
    Array::copyOf(buf,  v)
    return encFF3_1(cipher, radixConverter, T, n, v, u, A, B)
    }

    static public func encFF3_1(cipher: BlockCipher, radixConverter: RadixConverter, t: Array<Int8>, n: Int64, v: Int64, u: Int64, a: Array<Int16>, b: Array<Int16>): Array<Int16> {
    let bigRadix: BigInt = radixConverter.getRadix()
    let modVU: Array<BigInt> = calculateModUV(bigRadix, v, u)
    let m: Int64 = v
    // Note we keep A, B in reverse order throughout
    hroughout        Arrays.reverseInPlace(a)
    Arrays.reverseInPlace(b)
    for (i in 0..8) {
        // i.
        m = n - m
        let modulus: BigInt = modVU[1 - (i & 1)]
        let wOff: Int64 = 4 - ((i & 1) * 4)
        // ii. - iv.
        // ii. - iv.
        let y: BigInt = calculateY_FF3(cipher, t, wOff, i, b, radixConverter)
        // v.
        // v.
        let c: BigInt = radixConverter.fromEncoding(a).add(y).mod(modulus)
        // vi. - viii.
        / vi. - viii.            short[] C = a
        a = b
        b = C
        radixConverter.toEncoding(c, m, C)
    }
    Arrays.reverseInPlace(a)
    Arrays.reverseInPlace(b)
    return Arrays.concatenate(a, b)
    }

    static public func num(buf: Array<Int8>, off: Int64, len: Int64): BigInt {
    return BigInt(1, Arrays.copyOfRange(buf, off, off + len))
    }

    static public func prf(c: BlockCipher, x: Array<Int8>): Array<Int8> {
    if ((x.size % BLOCK_SIZE) != 0)        {
            throw new IllegalArgumentException() {
    }
    let m: Int64 = x.size / BLOCK_SIZE
    let y: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    for (i in 0..m) {
        Bytes.xorTo(BLOCK_SIZE, x, i * BLOCK_SIZE, y, 0)
        c.processBlock(y, 0, y, 0)
    }
    return y
    }

    static public func toByte(buf: Array<Int16>): Array<Int8> {
    let s: Array<Int8> = Array<Int8>(buf.size)
    var i = 0
    while (i != s.size) {
        s[i] = (byte)buf[i]
        i++
    }
    return s
    }

    static public func toShort(buf: Array<Int8>, off: Int64, len: Int64): Array<Int16> {
    let s: Array<Int16> = Array<Int16>(len)
    var i = 0
    while (i != s.size) {
        s[i] = (short)(buf[off + i] & 0xFF)
        i++
    }
    return s
    }

}