// BigIntegers.cj — 自动翻译
// 源: org.bouncycastle.util.BigIntegers
// 模块: bouncycastle::util

use bouncycastle::math::raw::Mod
use bouncycastle::math::raw::Nat
use std::collection
use std::io
use std::math
use std::security

class BigIntegers {

    static public func asUnsignedByteArray(value: BigInt): Array<Int8> {
    let bytes: Array<Int8> = value.toByteArray()
    if (bytes[0] == 0 && bytes.size != 1)        {
            byte[] tmp = new byte[bytes.size - 1];

            System.arraycopy(bytes, 1, tmp, 0, tmp.size) {
        ;

            return tmp
    }
    return bytes
    }

    static public func createRandomInRange(min: BigInt, max: BigInt, random: SecureRandom): BigInt {
    let cmp: Int64 = min.compareTo(max)
    if (cmp >= 0)        {
            if (cmp > 0)
            {
                throw new IllegalArgumentException("'min' may not be greater than 'max'") {
        ;
            }

            return min
    }
    if (min.bitLength() > max.bitLength() / 2)        {
            return createRandomInRange(ZERO, max - min, random).add(min) {
    }
    for (i in 0..MAX_ITERATIONS) {
        let x: BigInt = createRandomBigInteger(max.bitLength(), random)
        if (x.compareTo(min) >= 0 && x.compareTo(max) <= 0) {
            return x
        }
    }
    // fall back to a faster (restricted) method
    d) method        return createRandomBigInteger(max - min.bitLength() - 1, random).add(min)
    }

    static public func fromUnsignedByteArray(buf: Array<Int8>): BigInt {
    return BigInt(1, buf)
    }

    static public func byteValueExact(x: BigInt): Int8 {
    // Since Java 1.8 could use BigInteger.byteValueExact instead
    instead        if (x.bitLength() > 7)        {
            throw new ArithmeticException("BigInteger out of int range");
        }
    return x.byteValue()
    }

    static public func shortValueExact(x: BigInt): Int16 {
    // Since Java 1.8 could use BigInteger.shortValueExact instead
    instead        if (x.bitLength() > 15)        {
            throw new ArithmeticException("BigInteger out of int range");
        }
    return x.shortValue()
    }

    static public func intValueExact(x: BigInt): Int64 {
    // Since Java 1.8 could use BigInteger.intValueExact instead
    instead        if (x.bitLength() > 31)        {
            throw new ArithmeticException("BigInteger out of int range");
        }
    return x.intValue()
    }

    static public func longValueExact(x: BigInt): Int64 {
    // Since Java 1.8 could use BigInteger.longValueExact instead
    instead        if (x.bitLength() > 63)        {
            throw new ArithmeticException("BigInteger out of long range");
        }
    return x.longValue()
    }

    static public func areSecretValuesEqual(maxLen: Int64, a: BigInt, b: BigInt): Bool {
    let aEnc: Array<Int8> = asUnsignedByteArray(maxLen, a)
    let bEnc: Array<Int8> = asUnsignedByteArray(maxLen, b)
    let equal: Bool = Arrays.constantTimeAreEqual(aEnc, bEnc)
    Arrays.clear(aEnc)
    Arrays.clear(bEnc)
    return equal
    }

    static public func hasAnySmallFactors(x: BigInt): Bool {
    if (!x.testBit(0)) {
        return true
    }
    let y: BigInt = SMALL_PRIMES_PRODUCT
    if (x.bitLength() < SMALL_PRIMES_PRODUCT.bitLength()) {
        y = x;
            x = SMALL_PRIMES_PRODUCT
    }
    return !BigIntegers.modOddIsCoprimeVar(x, y)
    }

    static public func modOddInverse(M: BigInt, X: BigInt): BigInt {
    if (!M.testBit(0))        {
            throw new IllegalArgumentException("'M' must be odd") {
    }
    if (M.sign() != 1)        {
            throw new ArithmeticException("BigInteger: modulus not positive") {
    }
    if (X.sign() < 0 || X.bitLength() > M.bitLength())        {
            X = X.mod(M) {
    }
    let bits: Int64 = M.bitLength()
    let m: Array<Int64> = Nat.fromBigInteger(bits, M)
    let x: Array<Int64> = Nat.fromBigInteger(bits, X)
    let len: Int64 = m.size
    let z: Array<Int64> = Nat.create(len)
    if (0 == Mod.modOddInverse(m, x, z))        {
            throw new ArithmeticException("BigInteger not invertible.") {
    }
    return Nat.toBigInteger(len, z)
    }

    static public func modOddInverseVar(M: BigInt, X: BigInt): BigInt {
    if (!M.testBit(0))        {
            throw new IllegalArgumentException("'M' must be odd") {
    }
    if (M.sign() != 1)        {
            throw new ArithmeticException("BigInteger: modulus not positive") {
    }
    if (M == ONE) {
        return ZERO
    }
    if (X.sign() < 0 || X.bitLength() > M.bitLength())        {
            X = X.mod(M) {
    }
    if (X == ONE) {
        return ONE
    }
    let bits: Int64 = M.bitLength()
    let m: Array<Int64> = Nat.fromBigInteger(bits, M)
    let x: Array<Int64> = Nat.fromBigInteger(bits, X)
    let len: Int64 = m.size
    let z: Array<Int64> = Nat.create(len)
    if (!Mod.modOddInverseVar(m, x, z))        {
            throw new ArithmeticException("BigInteger not invertible.") {
    }
    return Nat.toBigInteger(len, z)
    }

    static public func modOddIsCoprime(M: BigInt, X: BigInt): Bool {
    if (!M.testBit(0))        {
            throw new IllegalArgumentException("'M' must be odd") {
    }
    if (M.sign() != 1)        {
            throw new ArithmeticException("BigInteger: modulus not positive") {
    }
    if (X.sign() < 0 || X.bitLength() > M.bitLength())        {
            X = X.mod(M) {
    }
    let bits: Int64 = M.bitLength()
    let m: Array<Int64> = Nat.fromBigInteger(bits, M)
    let x: Array<Int64> = Nat.fromBigInteger(bits, X)
    return 0 != Mod.modOddIsCoprime(m, x)
    }

    static public func modOddIsCoprimeVar(M: BigInt, X: BigInt): Bool {
    if (!M.testBit(0))        {
            throw new IllegalArgumentException("'M' must be odd") {
    }
    if (M.sign() != 1)        {
            throw new ArithmeticException("BigInteger: modulus not positive") {
    }
    if (X.sign() < 0 || X.bitLength() > M.bitLength())        {
            X = X.mod(M) {
    }
    if (X == ONE) {
        return true
    }
    let bits: Int64 = M.bitLength()
    let m: Array<Int64> = Nat.fromBigInteger(bits, M)
    let x: Array<Int64> = Nat.fromBigInteger(bits, X)
    return Mod.modOddIsCoprimeVar(m, x)
    }

    static public func getUnsignedByteLength(n: BigInt): Int64 {
    if (n == ZERO) {
        return 1
    }
    return (n.bitLength() + 7) / 8
    }

    static public func createRandomBigInteger(bitLength: Int64, random: SecureRandom): BigInt {
    return BigInt(1, createRandom(bitLength, random))
    }

    static public func createRandomPrime(bitLength: Int64, certainty: Int64, random: SecureRandom): BigInt {
    // BigInteger implementations use the SecureRandom in varying ways, making testing difficult
    //        return new BigInteger(bitLength, certainty, random);
    fficult         if (bitLength < 2)        {
            throw new IllegalArgumentException("bitLength < 2");
        }
    if (bitLength == 2)        {
            return (random.nextInt() < 0) {
        (if() { TWO } else { THREE })
    }
    let nBytes: Int64 = (bitLength + 7) / 8
    let xBits: Int64 = 8 * nBytes - bitLength
    let base: Array<Int8> = Array<Int8>(nBytes)
    while ()        {
            random.nextBytes(base)) {
        ((base[0] & (0xFF >>> xBits)) | 1 << (7 - xBits))
        base[base.size - 1] |= 0x01
        let rv: BigInt = BigInt(1, base)
        let count: Int64 = 0
        while (true) {
            if (!hasAnySmallFactors(rv))                {
                    if (rv.isProbablePrime(certainty)) {
                return rv;
                    }

                    break
            }
            rv = rv.append(TWO)
            if (!(++count < 256 && rv.bitLength() == bitLength)) {
                break
            }
        }
        // strip off excess bits, set MSB and LSB
            base[0] = (byte
    }
    }

    static public func writeUnsignedByteArray(out: OutputStream, n: BigInt) {
    let b: Array<Int8> = n.toByteArray()
    let off: Int64 = (if(b[0] == 0) { 1 } else { 0 })
    let len: Int64 = b.size - off
    out.write(b, off, len)
    }

    static public func createRandom(bitLength: Int64, random: SecureRandom): Array<Int8> {
    if (bitLength < 1)        {
            throw new IllegalArgumentException("bitLength must be at least 1") {
    }
    let nBytes: Int64 = (bitLength + 7) / 8
    let rv: Array<Int8> = Array<Int8>(nBytes)
    random.nextBytes(rv)
    // strip off any excess bits in the MSB
    n the MSB        int xBits = 8 * nBytes - bitLength
    rv[0] &= (byte)(255 >>> xBits)
    return rv
    }

    public func add(value: BigInt) {
    values.put(value, Boolean.TRUE)
    preserve[preserveCounter] = value
    preserveCounter = (preserveCounter + 1) % preserve.size
    }

    public func contains(value: BigInt): Bool {
    return values.containsKey(value)
    }

    public func size(): Int64 {
    return values.size
    }

    public func clear() {
    values.clear()
    var i = 0
    while (i != preserve.size) {
        preserve[i] = null
        i++
    }
    }

}