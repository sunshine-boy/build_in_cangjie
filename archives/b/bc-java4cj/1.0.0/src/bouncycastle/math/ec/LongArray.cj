// LongArray.cj — 自动翻译
// 源: org.bouncycastle.math.ec.LongArray
// 模块: bouncycastle::math::ec

use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Longs
use std::math

class LongArray {

    public func isOne(): Bool {
    let a: Array<Int64> = m_ints
    if (a[0] != 1L) {
        return false
    }
    for (i in 0..a.size) {
        if (a[i] != 0L) {
            return false
        }
    }
    return true
    }

    public func isZero(): Bool {
    let a: Array<Int64> = m_ints
    for (i in 0..a.size) {
        if (a[i] != 0L) {
            return false
        }
    }
    return true
    }

    public func getUsedLength(): Int64 {
    return getUsedLengthFrom(m_ints.size)
    }

    public func getUsedLengthFrom(from: Int64): Int64 {
    let a: Array<Int64> = m_ints
    from = min(from, a.size)
    if (from < 1) {
        return 0
    }
    // Check if first element will act as sentinel
    sentinel        if (a[0] != 0)        {
            while (a[--from] == 0)
            {
            }
            return from + 1;
        }
    while (true) {
        if (a[--from] != 0) {
            return from + 1
        }
        if (!(from > 0)) {
            break
        }
    }
    return 0
    }

    public func degree(): Int64 {
    let i: Int64 = m_ints.size
    var w: Int64
    while (true) {
        if (i == 0) {
            return 0
        }
        w = m_ints[--i]
        if (!(w == 0)) {
            break
        }
    }
    return i * Longs.SIZE + Longs.bitLength(w)
    }

    public func degreeFrom(limit: Int64): Int64 {
    let i: Int64 = (limit + 62) >>> 6
    var w: Int64
    while (true) {
        if (i == 0) {
            return 0
        }
        w = m_ints[--i]
        if (!(w == 0)) {
            break
        }
    }
    return i * Longs.SIZE + Longs.bitLength(w)
    }

    public func lowestCoefficient(): Int64 {
    //        for (int i = 0; i < m_ints.length; ++i)
    //        {
    //            long mi = m_ints[i];
    //            if (mi != 0)
    //            {
    //                int j = 0;
    //                while ((mi & 0xFFL) == 0)
    //                {
    //                    j += 8;
    //                    mi >>>= 8;
    //                }
    //                while ((mi & 1L) == 0)
    //                {
    //                    ++j;
    //                    mi >>>= 1;
    //                }
    //                return (i << 6) + j;
    //            }
    //        }
    //        return -1;
    //
    }

    public func resizedInts(newLen: Int64): Array<Int64> {
    let newInts: Array<Int64> = Array<Int64>(newLen)
    Array::copyOf(m_ints,  min(m_ints.size, newLen))
    return newInts
    }

    public func toBigInteger(): BigInt {
    let usedLen: Int64 = getUsedLength()
    if (usedLen == 0) {
        return ECConstants.ZERO
    }
    let highestInt: Int64 = m_ints[usedLen - 1]
    let temp: Array<Int8> = Array<Int8>(8)
    let barrI: Int64 = 0
    let trailingZeroBytesDone: Bool = false
    var j = 7
    while (j >= 0) {
        let thisByte: Int8 = (highestInt >>> (8 * j)).toInt8()
        if (trailingZeroBytesDone || (thisByte != 0)) {
            trailingZeroBytesDone = true;
                temp[barrI++] = thisByte
        }
        j--
    }
    let barrLen: Int64 = 8 * (usedLen - 1) + barrI
    let barr: Array<Int8> = Array<Int8>(barrLen)
    for (j in 0..barrI) {
        barr[j] = temp[j]
    }
    // Highest value int is done now
    done now        for (int iarrJ = usedLen - 2; iarrJ >= 0; iarrJ--)        {
            long mi = m_ints[iarrJ];
            for (int j = 7; j >= 0; j--)
            {
                barr[barrI++] = (byte)(mi >>> (8 * j));
            }
        }
    return BigInt(1, barr)
    }

    static public func shiftUp(x: Array<Int64>, xOff: Int64, count: Int64): Int64 {
    //        long prev = 0;
    //        for (int i = 0; i < count; ++i)
    //        {
    //            long next = x[xOff + i];
    //            x[xOff + i] = (next << 1) | prev;
    //            prev = next >>> 63;
    //        }
    //        return prev;
    //
    }

    public func addOne(): LongArray {
    if (m_ints.size == 0)        {
            return new LongArray(new long[]{ 1L }) {
    }
    let resultLen: Int64 = max(1, getUsedLength())
    let ints: Array<Int64> = resizedInts(resultLen)
    ints[0] ^= 1L
    return LongArray(ints)
    }

    public func addShiftedByBits(other: LongArray, bits: Int64) {
    //        int words = bits >>> 6;
    //        int shift = bits & 0x3F;
    //
    //        if (shift == 0)
    //        {
    //            addShiftedByWords(other, words);
    //            return;
    //        }
    //
    //        int otherUsedLen = other.getUsedLength();
    //        if (otherUsedLen == 0)
    //        {
    //            return;
    //        }
    //
    //        int minLen = otherUsedLen + words + 1;
    //        if (minLen > m_ints.length)
    //        {
    //            m_ints = resizedInts(minLen);
    //        }
    //
    //        long carry = addShiftedByBits(m_ints, words, other.m_ints, 0, otherUsedLen, shift);
    //        m_ints[otherUsedLen + words] ^= carry;
    //
    }

    public func addShiftedByBitsSafe(other: LongArray, otherDegree: Int64, bits: Int64) {
    let otherLen: Int64 = (otherDegree + 63) >>> 6
    let words: Int64 = bits >>> 6
    let shift: Int64 = bits & 0x3F
    if (shift == 0)        {
            add(m_ints, words, other.m_ints, 0, otherLen) {
        ;
            return
    }
    let carry: Int64 = addShiftedUp(m_ints, words, other.m_ints, 0, otherLen, shift)
    if (carry != 0L) {
        m_ints[otherLen + words] ^= carry
    }
    }

    static public func addShiftedUp(x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, count: Int64, shift: Int64): Int64 {
    let shiftInv: Int64 = 64 - shift
    let prev: Int64 = 0
    for (i in 0..count) {
        let next: Int64 = y[yOff + i]
        x[xOff + i] ^= (next << shift) | prev
        prev = next >>> shiftInv
    }
    return prev
    }

    static public func addShiftedDown(x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, count: Int64, shift: Int64): Int64 {
    let shiftInv: Int64 = 64 - shift
    let prev: Int64 = 0
    let i: Int64 = count
    while (--i >= 0)        {
            long next = y[yOff + i];
            x[xOff + i] ^= (next >>> shift) {
        | prev
        prev = next << shiftInv
    }
    return prev
    }

    public func addShiftedByWords(other: LongArray, words: Int64) {
    let otherUsedLen: Int64 = other.getUsedLength()
    if (otherUsedLen == 0) {
        return
    }
    let minLen: Int64 = otherUsedLen + words
    if (minLen > m_ints.size)        {
            m_ints = resizedInts(minLen) {
    }
    add(m_ints, words, other.m_ints, 0, otherUsedLen)
    }

    static public func add(x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, count: Int64) {
    for (i in 0..count) {
        x[xOff + i] ^= y[yOff + i]
    }
    }

    static public func addBoth(x: Array<Int64>, xOff: Int64, y1: Array<Int64>, y1Off: Int64, y2: Array<Int64>, y2Off: Int64, count: Int64) {
    for (i in 0..count) {
        x[xOff + i] ^= y1[y1Off + i] ^ y2[y2Off + i]
    }
    }

    static public func distribute(x: Array<Int64>, src: Int64, dst1: Int64, dst2: Int64, count: Int64) {
    for (i in 0..count) {
        let v: Int64 = x[src + i]
        x[dst1 + i] ^= v
        x[dst2 + i] ^= v
    }
    }

    public func getLength(): Int64 {
    return m_ints.size
    }

    static public func flipWord(buf: Array<Int64>, off: Int64, bit: Int64, word: Int64) {
    let n: Int64 = off + (bit >>> 6)
    let shift: Int64 = bit & 0x3F
    if (shift == 0) {
        buf[n] ^= word
    }
    else        {
            buf[n] ^= word << shift;
            word >>>= (64 - shift);
            if (word != 0)
            {
                buf[++n] ^= word;
            }
        }
    }

    static public func getWord(buf: Array<Int64>, off: Int64, len: Int64, bit: Int64): Int64 {
    //        int n = off + (bit >>> 6);
    //        int shift = bit & 0x3F;
    //        if (shift == 0)
    //        {
    //            return buf[n];
    //        }
    //        long result = buf[n] >>> shift;
    //        if (++n < len)
    //        {
    //            result |= buf[n] << (64 - shift);
    //        }
    //        return result;
    //
    }

    public func testBitZero(): Bool {
    return m_ints.size > 0 && (m_ints[0] & 1L) != 0
    }

    static public func testBit(buf: Array<Int64>, off: Int64, n: Int64): Bool {
    // theInt = n / 64
    = n / 64        int theInt = n >>> 6
    // theBit = n % 64
    = n % 64        int theBit = n & 0x3F
    let tester: Int64 = 1L << theBit
    return (buf[off + theInt] & tester) != 0
    }

    static public func flipBit(buf: Array<Int64>, off: Int64, n: Int64) {
    // theInt = n / 64
    = n / 64        int theInt = n >>> 6
    // theBit = n % 64
    = n % 64        int theBit = n & 0x3F
    let flipper: Int64 = 1L << theBit
    buf[off + theInt] ^= flipper
    }

    static public func setBit(buf: Array<Int64>, off: Int64, n: Int64) {
    //        // theInt = n / 64
    //        int theInt = n >>> 6;
    //        // theBit = n % 64
    //        int theBit = n & 0x3F;
    //        long setter = 1L << theBit;
    //        buf[off + theInt] |= setter;
    //
    }

    static public func clearBit(buf: Array<Int64>, off: Int64, n: Int64) {
    //        // theInt = n / 64
    //        int theInt = n >>> 6;
    //        // theBit = n % 64
    //        int theBit = n & 0x3F;
    //        long setter = 1L << theBit;
    //        buf[off + theInt] &= ~setter;
    //
    }

    static public func multiplyWord(a: Int64, b: Array<Int64>, bLen: Int64, c: Array<Int64>, cOff: Int64) {
    if ((a & 1L) != 0L)        {
            add(c, cOff, b, 0, bLen) {
    }
    let k: Int64 = 1
    while ((a >>>= 1) != 0L)        {
            if ((a & 1L) != 0L)
            {
                long carry = addShiftedUp(c, cOff, b, 0, bLen, k);
                if (carry != 0L) {
        c[cOff + bLen] ^= carry
        }
            }
            ++k
    }
    }

    public func modMultiplyLD(other: LongArray, m: Int64, ks: Array<Int64>): LongArray {
    // * Find out the degree of each argument and handle the zero cases
    // int aDeg = degree();
    if (aDeg == 0) {
        return this
    }
    let bDeg: Int64 = other.degree()
    if (bDeg == 0) {
        return other
    }
    // * Swap if necessary so that A is the smaller argument
    // LongArray A = this, B = other;
    if (aDeg > bDeg) {
        A = other; B = this;
            int tmp = aDeg; aDeg = bDeg; bDeg = tmp
    }
    // * Establish the word lengths of the arguments and result
    // int aLen = (aDeg + 63) >>> 6;
    let bLen: Int64 = (bDeg + 63) >>> 6
    let cLen: Int64 = (aDeg + bDeg + 62) >>> 6
    if (aLen == 1)        {
            long a0 = A.m_ints[0];
            if (a0 == 1L)
            {
                return B;
            }

            /*
             * Fast path for small A, with performance dependent only on the number of set bits
             */
            long[] c0 = new long[cLen];
            multiplyWord(a0, B.m_ints, bLen, c0, 0);

            /*
             * Reduce the raw answer against the reduction coefficients
             */
            return reduceResult(c0, 0, cLen, m, ks) {
    }
    // * Determine if B will get bigger during shifting
    // int bMax = (bDeg + 7 + 63) >>> 6;
    // * Lookup table for the offset of each B in the tables
    // int[] ti = new int[16];
    // * Precompute table of all 4-bit products of B
    // long[] T0 = new long[bMax << 4];
    let tOff: Int64 = bMax
    ti[1] = tOff
    Array::copyOf(B.m_ints,  bLen)
    for (i in 0..16) {
        ti[i] = (tOff += bMax)
        if ((i & 1) == 0)            {
                shiftUp(T0, tOff >>> 1, T0, tOff, bMax, 1) {
        }
        else            {
                add(T0, bMax, T0, tOff - bMax, T0, tOff, bMax);
            }
    }
    // * Second table with all 4-bit products of B shifted 4 bits
    // long[] T1 = new long[T0.length];
    shiftUp(T0, 0, T1, 0, T0.size, 4)
    //        shiftUp(T0, bMax, T1, bMax, tOff, 4);
    let a: Array<Int64> = A.m_ints
    let c: Array<Int64> = Array<Int64>(cLen)
    let MASK: Int64 = 0xF
    // * Lopez-Dahab algorithm
    // for (int k = 56; k >= 0; k -= 8)        {
            for (int j = 1; j < aLen; j += 2)
            {
                int aVal = (int)(a[j] >>> k);
                int u = aVal & MASK;
                int v = (aVal >>> 4) & MASK;
                addBoth(c, j - 1, T0, ti[u], T1, ti[v], bMax);
            }
            shiftUp(c, 0, cLen, 8);
        }
    var k = 56
    while (k >= 0) {
        for (j in 0..aLen) {
            let aVal: Int64 = (a[j] >>> k).toInt64()
            let u: Int64 = aVal & MASK
            let v: Int64 = (aVal >>> 4) & MASK
            addBoth(c, j, T0, ti[u], T1, ti[v], bMax)
        }
        if (k > 0)            {
                shiftUp(c, 0, cLen, 8) {
        }
        k -= 8
    }
    // * Finally the raw answer is collected, reduce it against the reduction coefficients
    // return reduceResult(c, 0, cLen, m, ks);
    }

    public func modMultiply(other: LongArray, m: Int64, ks: Array<Int64>): LongArray {
    // * Find out the degree of each argument and handle the zero cases
    // int aDeg = degree();
    if (aDeg == 0) {
        return this
    }
    let bDeg: Int64 = other.degree()
    if (bDeg == 0) {
        return other
    }
    // * Swap if necessary so that A is the smaller argument
    // LongArray A = this, B = other;
    if (aDeg > bDeg) {
        A = other; B = this;
            int tmp = aDeg; aDeg = bDeg; bDeg = tmp
    }
    // * Establish the word lengths of the arguments and result
    // int aLen = (aDeg + 63) >>> 6;
    let bLen: Int64 = (bDeg + 63) >>> 6
    let cLen: Int64 = (aDeg + bDeg + 62) >>> 6
    if (aLen == 1)        {
            long a0 = A.m_ints[0];
            if (a0 == 1L)
            {
                return B;
            }

            /*
             * Fast path for small A, with performance dependent only on the number of set bits
             */
            long[] c0 = new long[cLen];
            multiplyWord(a0, B.m_ints, bLen, c0, 0);

            /*
             * Reduce the raw answer against the reduction coefficients
             */
            return reduceResult(c0, 0, cLen, m, ks) {
    }
    // * Determine if B will get bigger during shifting
    // int bMax = (bDeg + 7 + 63) >>> 6;
    // * Lookup table for the offset of each B in the tables
    // int[] ti = new int[16];
    // * Precompute table of all 4-bit products of B
    // long[] T0 = new long[bMax << 4];
    let tOff: Int64 = bMax
    ti[1] = tOff
    Array::copyOf(B.m_ints,  bLen)
    for (i in 0..16) {
        ti[i] = (tOff += bMax)
        if ((i & 1) == 0)            {
                shiftUp(T0, tOff >>> 1, T0, tOff, bMax, 1) {
        }
        else            {
                add(T0, bMax, T0, tOff - bMax, T0, tOff, bMax);
            }
    }
    // * Second table with all 4-bit products of B shifted 4 bits
    // long[] T1 = new long[T0.length];
    shiftUp(T0, 0, T1, 0, T0.size, 4)
    //        shiftUp(T0, bMax, T1, bMax, tOff, 4);
    let a: Array<Int64> = A.m_ints
    let c: Array<Int64> = Array<Int64>(cLen << 3)
    let MASK: Int64 = 0xF
    // * Lopez-Dahab (Modified) algorithm
    // for (int aPos = 0; aPos < aLen; ++aPos)        {
            long aVal = a[aPos];
            int cOff = aPos;
            for (;;)
            {
                int u = (int)aVal & MASK;
                aVal >>>= 4;
                int v = (int)aVal & MASK;
                addBoth(c, cOff, T0, ti[u], T1, ti[v], bMax);
                aVal >>>= 4;
                if (aVal == 0L)
                {
                    break;
                }
                cOff += cLen;
            }
        }
    {
            int cOff = c.size;
            while ((cOff -= cLen) != 0)
            {
                addShiftedUp(c, cOff - cLen, c, cOff, cLen, 8);
            }
        }
    // * Finally the raw answer is collected, reduce it against the reduction coefficients
    // return reduceResult(c, 0, cLen, m, ks);
    }

    public func modMultiplyAlt(other: LongArray, m: Int64, ks: Array<Int64>): LongArray {
    // * Find out the degree of each argument and handle the zero cases
    // int aDeg = degree();
    if (aDeg == 0) {
        return this
    }
    let bDeg: Int64 = other.degree()
    if (bDeg == 0) {
        return other
    }
    // * Swap if necessary so that A is the smaller argument
    // LongArray A = this, B = other;
    if (aDeg > bDeg) {
        A = other; B = this;
            int tmp = aDeg; aDeg = bDeg; bDeg = tmp
    }
    // * Establish the word lengths of the arguments and result
    // int aLen = (aDeg + 63) >>> 6;
    let bLen: Int64 = (bDeg + 63) >>> 6
    let cLen: Int64 = (aDeg + bDeg + 62) >>> 6
    if (aLen == 1)        {
            long a0 = A.m_ints[0];
            if (a0 == 1L)
            {
                return B;
            }

            /*
             * Fast path for small A, with performance dependent only on the number of set bits
             */
            long[] c0 = new long[cLen];
            multiplyWord(a0, B.m_ints, bLen, c0, 0);

            /*
             * Reduce the raw answer against the reduction coefficients
             */
            return reduceResult(c0, 0, cLen, m, ks) {
    }
    // NOTE: This works, but is slower than width 4 processing
    //        if (aLen == 2)
    //        {
    //            /*
    //             * Use common-multiplicand optimization to save ~1/4 of the adds
    //             */
    //            long a1 = A.m_ints[0], a2 = A.m_ints[1];
    //            long aa = a1 & a2; a1 ^= aa; a2 ^= aa;
    //
    //            long[] b = B.m_ints;
    //            long[] c = new long[cLen];
    //            multiplyWord(aa, b, bLen, c, 1);
    //            add(c, 0, c, 1, cLen - 1);
    //            multiplyWord(a1, b, bLen, c, 0);
    //            multiplyWord(a2, b, bLen, c, 1);
    //
    //            /*
    //             * Reduce the raw answer against the reduction coefficients
    //             */
    //            return reduceResult(c, 0, cLen, m, ks);
    //        }
    // * Determine the parameters of the interleaved window algorithm: the 'width' in bits to
         * process together, the number of evaluation 'positions' implied by that width, and the
         * 'top' position at which the regular window algorithm stops.
    rocessing        */        int width, positions, top, banks
    // NOTE: width 4 is the fastest over the entire range of sizes used in current crypto
    //        width = 1; positions = 64; top = 64; banks = 4;
    //        width = 2; positions = 32; top = 64; banks = 4;
    //        width = 3; positions = 21; top = 63; banks = 3;
    t crypto         width = 4
    positions = 16
    top = 64
    banks = 8
    //        width = 5; positions = 13; top = 65; banks = 7;
    //        width = 7; positions = 9; top = 63; banks = 9;
    //        width = 8; positions = 8; top = 64; banks = 8;
    // * Determine if B will get bigger during shifting
    // int shifts = top < 64 ? positions : positions - 1;
    let bMax: Int64 = (bDeg + shifts + 63) >>> 6
    let bTotal: Int64 = bMax * banks, stride = width * banks
    // * Create a single temporary buffer, with an offset table to find the positions of things in it
    // int[] ci = new int[1 << width];
    let cTotal: Int64 = aLen
    {
            ci[0] = cTotal;
            cTotal += bTotal;
            ci[1] = cTotal;
            for (int i = 2; i < ci.size; ++i)
            {
                cTotal += cLen;
                ci[i] = cTotal;
            }
            cTotal += cLen;
        }
    // NOTE: Provide a safe dump for "high zeroes" since we are adding 'bMax' and not 'bLen'
    t 'bLen'        ++cTotal
    let c: Array<Int64> = Array<Int64>(cTotal)
    // Prepare A in interleaved form, according to the chosen width
    sen width        interleave(A.m_ints, 0, c, 0, aLen, width)
    // Make a working copy of B, since we will be shifting it
    ifting it        {
            int bOff = aLen;
            Array::copyOf(B.m_ints,  bLen);
            for (int bank = 1; bank < banks; ++bank)
            {
                shiftUp(c, aLen, c, bOff += bMax, bMax, bank);
            }
        }
    // * The main loop analyzes the interleaved windows in A, and for each non-zero window
         * a single word-array XOR is performed to a carefully selected slice of 'c'. The loop is
         * breadth-first, checking the lowest window in each word, then looping again for the
         * next higher window position.
    // int MASK = (1 << width) - 1;
    let k: Int64 = 0
    while ()        {
            int aPos = 0) {
        let index: Int64 = (& MASK as aVal).toInt64()
        if (index != 0)                    {
                        /*
                         * Add to a 'c' buffer based on the bit-pattern of 'index'. Since A is in
                         * interleaved form, the bits represent the current B shifted by 0, 'positions',
                         * 'positions' * 2, ..., 'positions' * ('width' - 1)
                         */
                        add(c, aPos + ci[index], c, bOff, bMax) {
        }
        if (++bank == banks) {
            break
        }
        bOff += bMax
        aVal >>>= width
        }
            }
            while (++aPos < aLen);

            if ((k += stride) >= top)
            {
                if (k >= 64)
                {                    break
        }

                /*
                 * Adjustment for window setups with top == 63, the final bit (if any) is processed
                 * as the top-bit of a window
                 */
                k = 64 - width;
                MASK &= MASK << (top - k);
            }

            /*
             * After each position has been checked for all words of A, B is shifted up 1 place
             */
            shiftUp(c, aLen, bTotal, banks)
        do
            {
                long aVal = c[aPos] >>> k;
                int bank = 0, bOff = aLen;
                for (;
    }
    let ciPos: Int64 = ci.size
    while (--ciPos > 1)        {
            if ((ciPos & 1L) == 0L)
            {
                /*
                 * For even numbers, shift contents and add to the half-position
                 */
                addShiftedUp(c, ci[ciPos >>> 1], c, ci[ciPos], cLen, positions);
            }
            else
            {
                /*
                 * For odd numbers, 'distribute' contents to the result and the next-lowest position
                 */
                distribute(c, ci[ciPos], ci[ciPos - 1], ci[1], cLen) {
        }
    }
    // * Finally the raw answer is collected, reduce it against the reduction coefficients
    // return reduceResult(c, ci[1], cLen, m, ks);
    }

    public func modReduce(m: Int64, ks: Array<Int64>): LongArray {
    let buf: Array<Int64> = Arrays.clone(m_ints)
    let rLen: Int64 = reduceInPlace(buf, 0, buf.size, m, ks)
    return LongArray(buf, 0, rLen)
    }

    public func multiply(other: LongArray, m: Int64, ks: Array<Int64>): LongArray {
    // * Find out the degree of each argument and handle the zero cases
    // int aDeg = degree();
    if (aDeg == 0) {
        return this
    }
    let bDeg: Int64 = other.degree()
    if (bDeg == 0) {
        return other
    }
    // * Swap if necessary so that A is the smaller argument
    // LongArray A = this, B = other;
    if (aDeg > bDeg) {
        A = other; B = this;
            int tmp = aDeg; aDeg = bDeg; bDeg = tmp
    }
    // * Establish the word lengths of the arguments and result
    // int aLen = (aDeg + 63) >>> 6;
    let bLen: Int64 = (bDeg + 63) >>> 6
    let cLen: Int64 = (aDeg + bDeg + 62) >>> 6
    if (aLen == 1)        {
            long a0 = A.m_ints[0];
            if (a0 == 1L)
            {
                return B;
            }

            /*
             * Fast path for small A, with performance dependent only on the number of set bits
             */
            long[] c0 = new long[cLen];
            multiplyWord(a0, B.m_ints, bLen, c0, 0);

            /*
             * Reduce the raw answer against the reduction coefficients
             */
//            return reduceResult(c0, 0, cLen, m, ks);
            return new LongArray(c0, 0, cLen) {
    }
    // * Determine if B will get bigger during shifting
    // int bMax = (bDeg + 7 + 63) >>> 6;
    // * Lookup table for the offset of each B in the tables
    // int[] ti = new int[16];
    // * Precompute table of all 4-bit products of B
    // long[] T0 = new long[bMax << 4];
    let tOff: Int64 = bMax
    ti[1] = tOff
    Array::copyOf(B.m_ints,  bLen)
    for (i in 0..16) {
        ti[i] = (tOff += bMax)
        if ((i & 1) == 0)            {
                shiftUp(T0, tOff >>> 1, T0, tOff, bMax, 1) {
        }
        else            {
                add(T0, bMax, T0, tOff - bMax, T0, tOff, bMax);
            }
    }
    // * Second table with all 4-bit products of B shifted 4 bits
    // long[] T1 = new long[T0.length];
    shiftUp(T0, 0, T1, 0, T0.size, 4)
    //        shiftUp(T0, bMax, T1, bMax, tOff, 4);
    let a: Array<Int64> = A.m_ints
    let c: Array<Int64> = Array<Int64>(cLen << 3)
    let MASK: Int64 = 0xF
    // * Lopez-Dahab (Modified) algorithm
    // for (int aPos = 0; aPos < aLen; ++aPos)        {
            long aVal = a[aPos];
            int cOff = aPos;
            for (;;)
            {
                int u = (int)aVal & MASK;
                aVal >>>= 4;
                int v = (int)aVal & MASK;
                addBoth(c, cOff, T0, ti[u], T1, ti[v], bMax);
                aVal >>>= 4;
                if (aVal == 0L)
                {
                    break;
                }
                cOff += cLen;
            }
        }
    {
            int cOff = c.size;
            while ((cOff -= cLen) != 0)
            {
                addShiftedUp(c, cOff - cLen, c, cOff, cLen, 8);
            }
        }
    // * Finally the raw answer is collected, reduce it against the reduction coefficients
    //        return reduceResult(c, 0, cLen, m, ks);
    // return new LongArray(c, 0, cLen);
    }

    public func reduce(m: Int64, ks: Array<Int64>) {
    let buf: Array<Int64> = m_ints
    let rLen: Int64 = reduceInPlace(buf, 0, buf.size, m, ks)
    if (rLen < buf.size)        {
            m_ints = new long[rLen];
            System.arraycopy(buf, 0, m_ints, 0, rLen) {
    }
    }

    static public func reduceResult(buf: Array<Int64>, off: Int64, len: Int64, m: Int64, ks: Array<Int64>): LongArray {
    let rLen: Int64 = reduceInPlace(buf, off, len, m, ks)
    return LongArray(buf, off, rLen)
    }

    static public func deInterleave(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64, rounds: Int64) {
    //        for (int i = 0; i < count; ++i)
    //        {
    //            z[zOff + i] = deInterleave(x[zOff + i], rounds);
    //        }
    //
    }

    static public func deInterleave32(x: Int64): Int64 {
    //        x = (x | (x >>> 1)) & 0x3333333333333333L;
    //        x = (x | (x >>> 2)) & 0x0F0F0F0F0F0F0F0FL;
    //        x = (x | (x >>> 4)) & 0x00FF00FF00FF00FFL;
    //        x = (x | (x >>> 8)) & 0x0000FFFF0000FFFFL;
    //        x = (x | (x >>> 16)) & 0x00000000FFFFFFFFL;
    //        return x;
    //
    }

    static public func reduceInPlace(buf: Array<Int64>, off: Int64, len: Int64, m: Int64, ks: Array<Int64>): Int64 {
    let mLen: Int64 = (m + 63) >>> 6
    if (len < mLen) {
        return len
    }
    let numBits: Int64 = min(len << 6, (m << 1) - 1)
    // TODO use actual degree?
    let excessBits: Int64 = (len << 6) - numBits
    while (excessBits >= 64) {
        --len
        excessBits -= 64
    }
    let kLen: Int64 = (if(ks.size, kMax = ks[kLen - 1], kNext = kLen > 1) { ks[kLen - 2] } else { 0 })
    let wordWiseLimit: Int64 = max(m, kMax + 64)
    let vectorableWords: Int64 = (excessBits + min(numBits - wordWiseLimit, m - kNext)) >> 6
    if (vectorableWords > 1)        {
            int vectorWiseWords = len - vectorableWords;
            reduceVectorWise(buf, off, len, vectorWiseWords, m, ks);
            while (len > vectorWiseWords) {
        buf[off + --len] = 0L;
            }
            numBits = vectorWiseWords << 6
    }
    if (numBits > wordWiseLimit)        {
            reduceWordWise(buf, off, len, wordWiseLimit, m, ks) {
        ;
            numBits = wordWiseLimit
    }
    if (numBits > m)        {
            reduceBitWise(buf, off, numBits, m, ks) {
    }
    return mLen
    }

    static public func reduceBitWise(buf: Array<Int64>, off: Int64, bitlength: Int64, m: Int64, ks: Array<Int64>) {
    while (--bitlength >= m)        {
            if (testBit(buf, off, bitlength))
            {
                reduceBit(buf, off, bitlength, m, ks) {
        }
    }
    }

    static public func reduceBit(buf: Array<Int64>, off: Int64, bit: Int64, m: Int64, ks: Array<Int64>) {
    flipBit(buf, off, bit)
    let n: Int64 = bit - m
    let j: Int64 = ks.size
    while (--j >= 0)        {
            flipBit(buf, off, ks[j] + n) {
    }
    flipBit(buf, off, n)
    }

    static public func reduceWordWise(buf: Array<Int64>, off: Int64, len: Int64, toBit: Int64, m: Int64, ks: Array<Int64>) {
    let toPos: Int64 = toBit >>> 6
    while (--len > toPos)        {
            long word = buf[off + len];
            if (word != 0)
            {
                buf[off + len] = 0;
                reduceWord(buf, off, (len << 6), word, m, ks) {
        }
    }
    {
            int partial = toBit & 0x3F;
            long word = buf[off + toPos] >>> partial;
            if (word != 0)
            {
                buf[off + toPos] ^= word << partial;
                reduceWord(buf, off, toBit, word, m, ks);
            }
        }
    }

    static public func reduceWord(buf: Array<Int64>, off: Int64, bit: Int64, word: Int64, m: Int64, ks: Array<Int64>) {
    let offset: Int64 = bit - m
    let j: Int64 = ks.size
    while (--j >= 0)        {
            flipWord(buf, off, offset + ks[j], word) {
    }
    flipWord(buf, off, offset, word)
    }

    static public func reduceVectorWise(buf: Array<Int64>, off: Int64, len: Int64, words: Int64, m: Int64, ks: Array<Int64>) {
    // * NOTE: It's important we go from highest coefficient to lowest, because for the highest
         * one (only) we allow the ranges to partially overlap, and therefore any changes must take
         * effect for the subsequent lower coefficients.
    // int baseBit = (words << 6) - m;
    let j: Int64 = ks.size
    while (--j >= 0)        {
            flipVector(buf, off, buf, off + words, len - words, baseBit + ks[j]) {
    }
    flipVector(buf, off, buf, off + words, len - words, baseBit)
    }

    static public func flipVector(x: Array<Int64>, xOff: Int64, y: Array<Int64>, yOff: Int64, yLen: Int64, bits: Int64) {
    xOff += bits >>> 6
    bits &= 0x3F
    if (bits == 0)        {
            add(x, xOff, y, yOff, yLen) {
    }
    else        {
            long carry = addShiftedDown(x, xOff + 1, y, yOff, yLen, 64 - bits);
            x[xOff] ^= carry;
        }
    }

    public func modSquare(m: Int64, ks: Array<Int64>): LongArray {
    let len: Int64 = getUsedLength()
    if (len == 0) {
        return this
    }
    let _2len: Int64 = len << 1
    let r: Array<Int64> = Array<Int64>(_2len)
    let pos: Int64 = 0
    while (pos < _2len)        {
            long mi = m_ints[pos >>> 1];
            r[pos++] = interleave2_32to64((int)mi);
            r[pos++] = interleave2_32to64((int)(mi >>> 32)) {
    }
    return new LongArray(r, 0, reduceInPlace(r, 0, r.size, m, ks))
    }

    public func modSquareN(n: Int64, m: Int64, ks: Array<Int64>): LongArray {
    let len: Int64 = getUsedLength()
    if (len == 0) {
        return this
    }
    let mLen: Int64 = (m + 63) >>> 6
    let r: Array<Int64> = Array<Int64>(mLen << 1)
    Array::copyOf(m_ints,  len)
    while (--n >= 0)        {
            squareInPlace(r, len, m, ks);
            len = reduceInPlace(r, 0, r.size, m, ks) {
    }
    return LongArray(r, 0, len)
    }

    public func square(m: Int64, ks: Array<Int64>): LongArray {
    let len: Int64 = getUsedLength()
    if (len == 0) {
        return this
    }
    let _2len: Int64 = len << 1
    let r: Array<Int64> = Array<Int64>(_2len)
    let pos: Int64 = 0
    while (pos < _2len)        {
            long mi = m_ints[pos >>> 1];
            r[pos++] = interleave2_32to64((int)mi);
            r[pos++] = interleave2_32to64((int)(mi >>> 32)) {
    }
    return LongArray(r, 0, r.size)
    }

    static public func squareInPlace(x: Array<Int64>, xLen: Int64, m: Int64, ks: Array<Int64>) {
    let pos: Int64 = xLen << 1
    while (--xLen >= 0)        {
            long xVal = x[xLen];
            x[--pos] = interleave2_32to64((int)(xVal >>> 32));
            x[--pos] = interleave2_32to64((int)xVal) {
    }
    }

    static public func interleave(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64, width: Int64) {
    match (width)        {
        case 3:
            interleave3(x, xOff, z, zOff, count);
            break;
        case 5:
            interleave5(x, xOff, z, zOff, count);
            break;
        case 7:
            interleave7(x, xOff, z, zOff, count);
            break;
        default:
            interleave2_n(x, xOff, z, zOff, count, Integers.bitLength(width) - 1) {
    }
    }

    static public func interleave3(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64) {
    for (i in 0..count) {
        z[zOff + i] = interleave3(x[xOff + i])
    }
    }

    static public func interleave3_21to63(x: Int64): Int64 {
    let r00: Int64 = INTERLEAVE3_TABLE[x & 0x7F]
    let r21: Int64 = INTERLEAVE3_TABLE[(x >>> 7) & 0x7F]
    let r42: Int64 = INTERLEAVE3_TABLE[x >>> 14]
    return (r42 & 0xFFFFFFFFL) << 42 | (r21 & 0xFFFFFFFFL) << 21 | (r00 & 0xFFFFFFFFL)
    }

    static public func interleave5(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64) {
    for (i in 0..count) {
        z[zOff + i] = interleave5(x[xOff + i])
    }
    }

    static public func interleave3_13to65(x: Int64): Int64 {
    let r00: Int64 = INTERLEAVE5_TABLE[x & 0x7F]
    let r35: Int64 = INTERLEAVE5_TABLE[x >>> 7]
    return (r35 & 0xFFFFFFFFL) << 35 | (r00 & 0xFFFFFFFFL)
    }

    static public func interleave7(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64) {
    for (i in 0..count) {
        z[zOff + i] = interleave7(x[xOff + i])
    }
    }

    static public func interleave2_n(x: Array<Int64>, xOff: Int64, z: Array<Int64>, zOff: Int64, count: Int64, rounds: Int64) {
    for (i in 0..count) {
        z[zOff + i] = interleave2_n(x[xOff + i], rounds)
    }
    }

    static public func interleave4_16to64(x: Int64): Int64 {
    let r00: Int64 = INTERLEAVE4_TABLE[x & 0xFF]
    let r32: Int64 = INTERLEAVE4_TABLE[x >>> 8]
    return (r32 & 0xFFFFFFFFL) << 32 | (r00 & 0xFFFFFFFFL)
    }

    static public func interleave2_32to64(x: Int64): Int64 {
    let r00: Int64 = INTERLEAVE2_TABLE[x & 0xFF] | INTERLEAVE2_TABLE[(x >>> 8) & 0xFF] << 16
    let r32: Int64 = INTERLEAVE2_TABLE[(x >>> 16) & 0xFF] | INTERLEAVE2_TABLE[x >>> 24] << 16
    return (r32 & 0xFFFFFFFFL) << 32 | (r00 & 0xFFFFFFFFL)
    }

    static public func expItohTsujii2(B: LongArray, n: Int64, m: Int64, ks: Array<Int64>): LongArray {
    //        LongArray t1 = B, t3 = new LongArray(new long[]{ 1L });
    //        int scale = 1;
    //
    //        int numTerms = n;
    //        while (numTerms > 1)
    //        {
    //            if ((numTerms & 1) != 0)
    //            {
    //                t3 = t3.modMultiply(t1, m, ks);
    //                t1 = t1.modSquareN(scale, m, ks);
    //            }
    //
    //            LongArray t2 = t1.modSquareN(scale, m, ks);
    //            t1 = t1.modMultiply(t2, m, ks);
    //            numTerms >>>= 1; scale <<= 1;
    //        }
    //
    //        return t3.modMultiply(t1, m, ks);
    //
    }

    static public func expItohTsujii23(B: LongArray, n: Int64, m: Int64, ks: Array<Int64>): LongArray {
    //        LongArray t1 = B, t3 = new LongArray(new long[]{ 1L });
    //        int scale = 1;
    //
    //        int numTerms = n;
    //        while (numTerms > 1)
    //        {
    //            boolean m03 = numTerms % 3 == 0;
    //            boolean m14 = !m03 && (numTerms & 1) != 0;
    //
    //            if (m14)
    //            {
    //                t3 = t3.modMultiply(t1, m, ks);
    //                t1 = t1.modSquareN(scale, m, ks);
    //            }
    //
    //            LongArray t2 = t1.modSquareN(scale, m, ks);
    //            t1 = t1.modMultiply(t2, m, ks);
    //
    //            if (m03)
    //            {
    //                t2 = t2.modSquareN(scale, m, ks);
    //                t1 = t1.modMultiply(t2, m, ks);
    //                numTerms /= 3; scale *= 3;
    //            }
    //            else
    //            {
    //                numTerms >>>= 1; scale <<= 1;
    //            }
    //        }
    //
    //        return t3.modMultiply(t1, m, ks);
    //
    }

    static public func expItohTsujii235(B: LongArray, n: Int64, m: Int64, ks: Array<Int64>): LongArray {
    //        LongArray t1 = B, t4 = new LongArray(new long[]{ 1L });
    //        int scale = 1;
    //
    //        int numTerms = n;
    //        while (numTerms > 1)
    //        {
    //            if (numTerms % 5 == 0)
    //            {
    ////                t1 = expItohTsujii23(t1, 5, m, ks);
    //
    //                LongArray t3 = t1;
    //                t1 = t1.modSquareN(scale, m, ks);
    //
    //                LongArray t2 = t1.modSquareN(scale, m, ks);
    //                t1 = t1.modMultiply(t2, m, ks);
    //                t2 = t1.modSquareN(scale << 1, m, ks);
    //                t1 = t1.modMultiply(t2, m, ks);
    //
    //                t1 = t1.modMultiply(t3, m, ks);
    //
    //                numTerms /= 5; scale *= 5;
    //                continue;
    //            }
    //
    //            boolean m03 = numTerms % 3 == 0;
    //            boolean m14 = !m03 && (numTerms & 1) != 0;
    //
    //            if (m14)
    //            {
    //                t4 = t4.modMultiply(t1, m, ks);
    //                t1 = t1.modSquareN(scale, m, ks);
    //            }
    //
    //            LongArray t2 = t1.modSquareN(scale, m, ks);
    //            t1 = t1.modMultiply(t2, m, ks);
    //
    //            if (m03)
    //            {
    //                t2 = t2.modSquareN(scale, m, ks);
    //                t1 = t1.modMultiply(t2, m, ks);
    //                numTerms /= 3; scale *= 3;
    //            }
    //            else
    //            {
    //                numTerms >>>= 1; scale <<= 1;
    //            }
    //        }
    //
    //        return t4.modMultiply(t1, m, ks);
    //
    }

    public func modInverse(m: Int64, ks: Array<Int64>): LongArray {
    // * Fermat's Little Theorem
    //        LongArray A = this;
    //        LongArray B = A.modSquare(m, ks);
    //        LongArray R0 = B, R1 = B;
    //        for (int i = 2; i < m; ++i)
    //        {
    //            R1 = R1.modSquare(m, ks);
    //            R0 = R0.modMultiply(R1, m, ks);
    //        }
    //
    //        return R0;
    // * Itoh-Tsujii
    //        LongArray B = modSquare(m, ks);
    //        switch (m)
    //        {
    //        case 409:
    //            return expItohTsujii23(B, m - 1, m, ks);
    //        case 571:
    //            return expItohTsujii235(B, m - 1, m, ks);
    //        case 163:
    //        case 233:
    //        case 283:
    //        default:
    //            return expItohTsujii2(B, m - 1, m, ks);
    //        }
    // * Inversion in F2m using the extended Euclidean algorithm
         * 
         * Input: A nonzero polynomial a(z) of degree at most m-1
         * Output: a(z)^(-1) mod f(z)
    // */        */        int uzDegree = degree();
    if (uzDegree == 0)        {
            throw new IllegalStateException() {
    }
    if (uzDegree == 1) {
        return this
    }
    // u(z) := a(z)
    // v(z) := f(z)
    // g1(z) := 1, g2(z) := 0
    ) := a(z)        LongArray uz = (LongArray)clone();        int t = (m + 63) >>> 6;) := f(z)        LongArray vz = new LongArray(t);        reduceBit(vz.m_ints, 0, m, m, ks);2(z) := 0        LongArray g1z = new LongArray(t);        g1z.m_ints[0] = 1L;        LongArray g2z = new LongArray(t);        int[] uvDeg = new int[]{ uzDegree, m + 1 }
    ;        LongArray[] uv = new LongArray[]{ uz, vz }
    ;        int[] ggDeg = new int[]{ 1, 0 }
    ;        LongArray[] gg = new LongArray[]{ g1z, g2z }
    ;        int b = 1;        int duv1 = uvDeg[b];        int dgg1 = ggDeg[b];        int j = duv1 - uvDeg[1 - b];        for (;;)        {
            if (j < 0)
            {
                j = -j;
                uvDeg[b] = duv1;
                ggDeg[b] = dgg1;
                b = 1 - b;
                duv1 = uvDeg[b];
                dgg1 = ggDeg[b];
            }

            uv[b].addShiftedByBitsSafe(uv[1 - b], uvDeg[1 - b], j);

            int duv2 = uv[b].degreeFrom(duv1);
            if (duv2 == 0)
            {
                return gg[1 - b];
            }

            {
                int dgg2 = ggDeg[1 - b];
                gg[b].addShiftedByBitsSafe(gg[1 - b], dgg2, j);
                dgg2 += j;

                if (dgg2 > dgg1)
                {
                    dgg1 = dgg2;
                }
                else if (dgg2 == dgg1)
                {
                    dgg1 = gg[b].degreeFrom(dgg1);
                }
            }

            j += (duv2 - duv1);
            duv1 = duv2;
        }
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof LongArray)) {
        return false
    }
    let other: LongArray = (o as LongArray)
    let usedLen: Int64 = getUsedLength()
    if (other.getUsedLength() != usedLen) {
        return false
    }
    for (i in 0..usedLen) {
        if (m_ints[i] != other.m_ints[i]) {
            return false
        }
    }
    return true
    }

    public func hashCode(): Int64 {
    let usedLen: Int64 = getUsedLength()
    let hash: Int64 = 1
    for (i in 0..usedLen) {
        let mi: Int64 = m_ints[i]
        hash *= 31
        hash ^= (int)mi
        hash *= 31
        hash ^= (int)(mi >>> 32)
    }
    return hash
    }

    public func clone(): Any {
    return new LongArray(Arrays.clone(m_ints))
    }

    public func toString(): String {
    let i: Int64 = getUsedLength()
    if (i == 0) {
        return "0"
    }
    // StringBuffer sb = new StringBuffer(Long.toBinaryString(m_ints[--i]));
        while (--i >= 0)
        {
            String s = Long.toBinaryString(m_ints[i]);

            // Add leading zeroes, except for highest significant word
            int len = s.length();
            if (len < 64)
            {
                sb.append(ZEROES.substring(len));
            }

            sb.append(s);
        }
        return sb.toString();
    /        return "not supported"
    }

}