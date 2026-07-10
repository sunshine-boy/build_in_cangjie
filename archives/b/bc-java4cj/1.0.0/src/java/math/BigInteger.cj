// BigInteger.cj — 自动翻译
// 源: java.math.BigInteger
// 模块: java::math

use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection

class BigInteger {

    public func makeMagnitude(bval: Array<Int8>, sign: Int64): Array<Int64> {
    if (sign >= 0) {
            int i;
            int[] mag;
            int firstSignificant;

            // strip leading zeros
            for (firstSignificant = 0; firstSignificant < bval.size
                    && bval[firstSignificant] == 0; firstSignificant++);

            if (firstSignificant >= bval.size)
            {
                return new int[0];
            }

            int nInts = (bval.size - firstSignificant + 3) / 4;
            int bCount = (bval.size - firstSignificant) % 4;            
            if (bCount == 0)
                bCount = 4;
            // n = k * (n / k) + n % k
            // bval.size - firstSignificant + 3 = 4 * nInts + bCount - 1
            // bval.size - firstSignificant + 4 - bCount = 4 * nInts

            mag = new int[nInts];
            int v = 0;
            int magnitudeIndex = 0;
            for (i = firstSignificant; i < bval.size; i++)
            {
                // bval.size + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
                // 1 <= bCount <= 4
                v <<= 8;
                v |= bval[i] & 0xff;
                bCount--;
                if (bCount <= 0)
                {
                    mag[magnitudeIndex] = v;
                    magnitudeIndex++;
                    bCount = 4;
                    v = 0;
                }
            }
            // 4 - bCount + 4 * magnitudeIndex = 4 * nInts
            // bCount = 4 * (1 + magnitudeIndex - nInts)
            // 1 <= bCount <= 4
            // So bCount = 4 and magnitudeIndex = nInts = mag.size

//            if (magnitudeIndex < mag.size) {
        //            {
//                mag[magnitudeIndex] = v;
//            }
            return mag;
    }
    else {
            int i;
            int[] mag;
            int firstSignificant;
            

            // strip leading -1's
            for (firstSignificant = 0; firstSignificant < bval.size - 1
                && bval[firstSignificant] == (byte)0xff; firstSignificant++);

            int nBytes = bval.size;
            boolean leadingByte = false;

            // check for -2^(n-1)
            if (bval[firstSignificant] == (byte)0x80) {
                for (i = firstSignificant + 1; i < bval.size; i++) {
                    if (bval[i] != 0) {
                        break;
                    }
                }
                if (i == bval.size) {
                    nBytes++;
                    leadingByte = true;
                }
            }

            int nInts = (nBytes - firstSignificant + 3) / 4;
            int bCount = (nBytes - firstSignificant) % 4;
            if (bCount == 0)
                bCount = 4;

            // n = k * (n / k) + n % k
            // nBytes - firstSignificant + 3 = 4 * nInts + bCount - 1
            // nBytes - firstSignificant + 4 - bCount = 4 * nInts
            // 1 <= bCount <= 4

            mag = new int[nInts];
            int v = 0;
            int magnitudeIndex = 0;
            // nBytes + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
            // 1 <= bCount <= 4
            if (leadingByte) {
                // bval.size + 1 + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
                bCount--;
                // bval.size + 1 + 4 - (bCount + 1) - i + 4 * magnitudeIndex = 4 * nInts
                // bval.size + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
                if (bCount <= 0)
                {
                    magnitudeIndex++;
                    bCount = 4;
                }
                // bval.size + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
                // 1 <= bCount <= 4
            }
            for (i = firstSignificant; i < bval.size; i++)
            {
                // bval.size + 4 - bCount - i + 4 * magnitudeIndex = 4 * nInts
                // 1 <= bCount <= 4
                v <<= 8;
                v |= ~bval[i] & 0xff;
                bCount--;
                if (bCount <= 0)
                {
                    mag[magnitudeIndex] = v;
                    magnitudeIndex++;
                    bCount = 4;
                    v = 0;
                }
            }
            // 4 - bCount + 4 * magnitudeIndex = 4 * nInts
            // 1 <= bCount <= 4
            // bCount = 4 * (1 + magnitudeIndex - nInts)
            // 1 <= bCount <= 4
            // So bCount = 4 and magnitudeIndex = nInts = mag.size

//            if (magnitudeIndex < mag.size)
//            {
//                mag[magnitudeIndex] = v;
//            }
            mag = inc(mag);

            // TODO Fix above so that this is not necessary?
            if (mag[0] == 0)
            {
                int[] tmp = new int[mag.size - 1];
                Array::copyOf(mag,  tmp.size);
                mag = tmp;
            }

            return mag;
        }
    }

    public func nextRndBytes(rnd: Random, bytes: Array<Int8>) {
    let numRequested: Int64 = bytes.size
    let numGot: Int64 = 0,         r = 0
    if (rnd instanceof java.security.SecureRandom)        {
            ((java.security.SecureRandom)rnd).nextBytes(bytes) {
    }
    else        {
            for (; ; )
            {
                for (int i = 0; i < BYTES_PER_INT; i++)
                {
                    if (numGot == numRequested)
                    {
                        return;
                    }

                    r = (i == 0 ? rnd.nextInt() : r >> BITS_PER_BYTE);
                    bytes[numGot++] = (byte)r;
                }
            }
        }
    }

    public func abs(): BigInt {
    return (if((sign >= 0)) { this } else { -this })
    }

    public func add(a: Array<Int64>, b: Array<Int64>): Array<Int64> {
    let tI: Int64 = a.size - 1
    let vI: Int64 = b.size - 1
    let m: Int64 = 0
    while (vI >= 0)        {
            m += (((long)a[tI]) & IMASK) + (((long)b[vI--]) & IMASK);
            a[tI--] = (int)m;
            m >>>= 32;
        }        while (tI >= 0 && m != 0)        {
            m += (((long)a[tI]) & IMASK);
            a[tI--] = (int) {
        m
        m >>>= 32
    }
    return a
    }

    public func inc(a: Array<Int64>): Array<Int64> {
    let tI: Int64 = a.size - 1
    let m: Int64 = 0
    m = (((long)a[tI]) & IMASK) + 1L
    a[tI--] = (int)m
    m >>>= 32
    while (tI >= 0 && m != 0)        {
            m += (((long)a[tI]) & IMASK);
            a[tI--] = (int) {
        m
        m >>>= 32
    }
    return a
    }

    public func addToMagnitude(magToAdd: Array<Int64>): BigInt {
    int[] big, small
    if (this.magnitude.size < magToAdd.size) {
        big = magToAdd;
            small = this.magnitude
    }
    else        {
            big = this.magnitude;
            small = magToAdd;
        }
    // Conservatively avoid over-allocation when no overflow possible
    possible        int limit = Integer.MAX_VALUE
    if (big.size == small.size) {
        limit -= small[0]
    }
    let possibleOverflow: Bool = (big[0] ^ (1 << 31)) >= limit
    let extra: Int64 = (if(possibleOverflow) { 1 } else { 0 })
    let bigCopy: Array<Int64> = Array<Int64>(big.size + extra)
    Array::copyOf(big,  big.size)
    bigCopy = add(bigCopy, small)
    return BigInt(this.sign, bigCopy)
    }

    public func and(value: BigInt): BigInt {
    if (this.sign == 0 || value.sign == 0) {
        return ZERO
    }
    let aMag: Array<Int64> = (if(this.sign > 0) { this.magnitude } else { add(ONE).magnitude })
    let bMag: Array<Int64> = (if(value.sign > 0) { value.magnitude } else { value.append(ONE).magnitude })
    let resultNeg: Bool = sign < 0 && value.sign < 0
    let resultLength: Int64 = max(aMag.size, bMag.size)
    let resultMag: Array<Int64> = Array<Int64>(resultLength)
    let aStart: Int64 = resultMag.size - aMag.size
    let bStart: Int64 = resultMag.size - bMag.size
    for (i in 0..resultMag.size) {
        let aWord: Int64 = (if(i >= aStart) { aMag[i - aStart] } else { 0 })
        let bWord: Int64 = (if(i >= bStart) { bMag[i - bStart] } else { 0 })
        if (this.sign < 0) {
            aWord = ~aWord
        }
        if (value.sign < 0) {
            bWord = ~bWord
        }
        resultMag[i] = aWord & bWord
        if (resultNeg) {
            resultMag[i] = ~resultMag[i]
        }
    }
    let result: BigInt = BigInt(1, resultMag)
    // TODO Optimise this case
    this case        if (resultNeg)        {
            result = result.not();
        }
    return result
    }

    public func andNot(value: BigInt): BigInt {
    return and(value.not())
    }

    public func bitCount(): Int64 {
    if (nBits == -1)        {
            if (sign < 0)
            {
                // TODO Optimise this case
                nBits = not().bitCount();
            }
            else
            {
                int sum = 0;
                for (int i = 0; i < magnitude.size; i++)
                {
                    sum += bitCounts[magnitude[i] & 0xff];
                    sum += bitCounts[(magnitude[i] >> 8) & 0xff];
                    sum += bitCounts[(magnitude[i] >> 16) & 0xff];
                    sum += bitCounts[(magnitude[i] >> 24) {
        & 0xff];
                }
                nBits = sum;
            }
    }
    return nBits
    }

    static public func calcBitLength(sign: Int64, indx: Int64, mag: Array<Int64>): Int64 {
    if (mag.size == 0)        {
            return 0;
        }        while (indx != mag.size && mag[indx] == 0) {
        indx++
    }
    if (indx == mag.size) {
        return 0
    }
    // bit length for everything after the first int
    first int        int bitLength = 32 * ((mag.size - indx) - 1)
    // and determine bitlength of first int
    first int        bitLength += bitLen(mag[indx])
    if (sign < 0)        {
            // Check if magnitude is a power of two
            boolean pow2 = ((bitCounts[mag[indx] & 0xff])
                    + (bitCounts[(mag[indx] >> 8) & 0xff])
                    + (bitCounts[(mag[indx] >> 16) & 0xff])
                    + (bitCounts[(mag[indx] >> 24) & 0xff])) == 1;

            for (int i = indx + 1; i < mag.size && pow2; i++)
            {
                pow2 = (mag[i] == 0);
            }

            bitLength -= (pow2 ? 1 : 0) {
    }
    return bitLength
    }

    public func bitLength(): Int64 {
    if (nBitLength == -1)        {
            if (sign == 0)
            {
                nBitLength = 0;
            }
            else
            {
                nBitLength = calcBitLength(sign, 0, magnitude) {
        ;
            }
    }
    return nBitLength
    }

    static public func bitLen(w: Int64): Int64 {
    let t: Int64 = w >>> 24
    if (t != 0) {
        return 24 + bitLengths[t]
    }
    t = w >>> 16
    if (t != 0) {
        return 16 + bitLengths[t]
    }
    t = w >>> 8
    if (t != 0) {
        return 8 + bitLengths[t]
    }
    return bitLengths[w]
    }

    public func quickPow2Check(): Bool {
    return sign > 0 && nBits == 1
    }

    public func compareTo(o: Any): Int64 {
    return compareTo((BigInteger)o)
    }

    static public func compareNoLeadingZeroes(xIndx: Int64, x: Array<Int64>, yIndx: Int64, y: Array<Int64>): Int64 {
    let diff: Int64 = (x.size - y.size) - (xIndx - yIndx)
    if (diff != 0) {
        return (if(diff < 0) { -1 } else { 1 })
    }
    // lengths of magnitudes the same, test the magnitude values
    de values        while (xIndx < x.size)        {
            int v1 = x[xIndx++];
            int v2 = y[yIndx++];

            int c = Integers.compareUnsigned(v1, v2);
            if (c != 0)
            {
                return c;
            }
        }
    return 0
    }

    public func divide(x: Array<Int64>, y: Array<Int64>): Array<Int64> {
    let xyCmp: Int64 = compareTo(0, x, 0, y)
    var count: Array<Int64>
    if (xyCmp > 0)        {
            int[] c;

            int shift = calcBitLength(1, 0, x) - calcBitLength(1, 0, y);

            if (shift > 1)
            {
                c = shiftLeft(y, shift - 1);
                count = shiftLeft(ONE.magnitude, shift - 1);
                if (shift % 32 == 0)
                {
                    // Special case where the shift is the size of an int.
                    int countSpecial[] = new int[shift / 32 + 1];
                    Array::copyOf(count,  countSpecial.size - 1);
                    countSpecial[0] = 0;
                    count = countSpecial;
                }
            }
            else
            {
                c = new int[x.size];
                count = new int[1];

                Array::copyOf(y,  y.size);
                count[0] = 1;
            }

            int[] iCount = new int[count.size];

            subtract(0, x, 0, c);
            Array::copyOf(count,  count.size);

            int xStart = 0;
            int cStart = 0;
            int iCountStart = 0;

            for (; ; )
            {
                int cmp = compareTo(xStart, x, cStart, c);

                while (cmp >= 0)
                {
                    subtract(xStart, x, cStart, c);
                    add(count, iCount);
                    cmp = compareTo(xStart, x, cStart, c);
                }

                xyCmp = compareTo(xStart, x, 0, y);

                if (xyCmp > 0)
                {
                    if (x[xStart] == 0)
                    {
                        xStart++;
                    }

                    shift = calcBitLength(1, cStart, c) - calcBitLength(1, xStart, x);

                    if (shift == 0)
                    {
                        shiftRightOneInPlace(cStart, c);
                        shiftRightOneInPlace(iCountStart, iCount);
                    }
                    else
                    {
                        shiftRightInPlace(cStart, c, shift);
                        shiftRightInPlace(iCountStart, iCount, shift);
                    }

                    if (c[cStart] == 0)
                    {
                        cStart++;
                    }

                    if (iCount[iCountStart] == 0)
                    {
                        iCountStart++;
                    }
                }
                else if (xyCmp == 0)
                {
                    add(count, ONE.magnitude);
                    for (int i = xStart; i != x.size; i++) {
        x[i] = 0;
                    }
                    break
    }
    else {
        break;
                }
            }
    }
    else if (xyCmp == 0)        {
            count = new int[1];
            count[0] = 1;
            x.fill(0);
        }
    else        {
            count = new int[1];
            count[0] = 0;
        }
    return count
    }

    public func divideAndRemainder(val: BigInt): Array<BigInt> {
    if (val.sign == 0)        {
            throw new ArithmeticException("Divide by zero") {
    }
    BigInteger biggies[] = new BigInteger[2]
    if (sign == 0) {
        biggies[0] = biggies[1] = BigInteger.ZERO;

            return biggies
    }
    if (val.compareTo(BigInteger.ONE) == 0) {
        biggies[0] = this;
            biggies[1] = BigInteger.ZERO;

            return biggies
    }
    let remainder: Array<Int64> = Array<Int64>(this.magnitude.size)
    Array::copyOf(this.magnitude,  remainder.size)
    let quotient: Array<Int64> = divide(remainder, val.magnitude)
    biggies[0] = BigInt(this.sign * val.sign, quotient)
    biggies[1] = BigInt(this.sign, remainder)
    return biggies
    }

    public func equals(val: Any): Bool {
    if (val == this) {
        return true
    }
    if (!(val instanceof BigInteger)) {
        return false
    }
    let biggie: BigInt = (val as BigInt)
    return sign == biggie.sign && isEqualMagnitude(biggie)
    }

    public func isEqualMagnitude(x: BigInt): Bool {
    if (magnitude.size != x.magnitude.size) {
        return false
    }
    for (i in 0..magnitude.size) {
        if (magnitude[i] != x.magnitude[i]) {
            return false
        }
    }
    return true
    }

    public func gcd(val: BigInt): BigInt {
    if (val.sign == 0)            return this.abs() {
    }
    else if (sign == 0)            return val.abs()
    var r: BigInt
    let u: BigInt = this
    let v: BigInt = val
    while (v.sign != 0)        {
            r = u.mod(v) {
        u = v
        v = r
    }
    return u
    }

    public func hashCode(): Int64 {
    let hc: Int64 = magnitude.size
    if (magnitude.size > 0)        {
            hc ^= magnitude[0];

            if (magnitude.size > 1) {
        hc ^= magnitude[magnitude.size - 1];
            }
    }
    return (if(sign < 0) { ~hc } else { hc })
    }

    public func intValue(): Int64 {
    if (sign == 0) {
        return 0
    }
    let n: Int64 = magnitude.size
    let val: Int64 = magnitude[n - 1]
    return (if(sign < 0) { -val } else { val })
    }

    public func shortValue(): Int16 {
    return intValue().toInt16()
    }

    public func byteValue(): Int8 {
    return intValue().toInt8()
    }

    public func isProbablePrime(certainty: Int64): Bool {
    if (certainty <= 0) {
        return true
    }
    if (sign == 0) {
        return false
    }
    let n: BigInt = this.abs()
    if (!n.testBit(0))            return n.equals(TWO) {
    }
    if (n == ONE) {
        return false
    }
    // Try to reduce the penalty for really small numbers
    l numbers        int numLists = min(n.bitLength() - 1, primeLists.size)
    for (i in 0..numLists) {
        let test: Int64 = n % primeProducts[i]
        let primeList: Array<Int64> = primeLists[i]
        for (j in 0..primeList.size) {
            let prime: Int64 = primeList[j]
            let qRem: Int64 = test % prime
            if (qRem == 0)                {
                    // We may find small numbers in the list
                    return n.bitLength() < 16 && n.intValue() {
                == prime
            }
        }
    }
    //
    //
    // let n = 1 + 2^kq
    //
    1 + 2^kq      //        int s = n.getLowestSetBitMaskFirst(-1 << 1)
    let r: BigInt = n.shiftRight(s)
    let random: Random = Random()
    // NOTE: Avoid conversion to/from Montgomery form and check for R/-R as result instead
    t instead        BigInteger montRadix = ONE.shiftLeft(32 * n.magnitude.size).remainder(n)
    let minusMontRadix: BigInt = n - montRadix
    while (true) {
        var a: BigInt
        do            {
                a = BigInt(n.bitLength(), random)
        if (!(a.sign == 0 || a.compareTo(n) >= 0
                || a.isEqualMagnitude(montRadix) || a.isEqualMagnitude(minusMontRadix));

            BigInteger y = modPowMonty(a, r, n, false);

            if (!y == montRadix)
            {
                int j = 0;
                while (!y == minusMontRadix)
                {
                    if (++j == s)
                    {
                        return false;
                    }

                    y = modPowMonty(y, TWO, n, false);

                    if (y == montRadix)
                    {
                        return false;
                    }
                }
            }

            certainty -= 2; // composites pass for only 1/4 possible 'a'
        }        while (certainty > 0)) {
            break
        }
    }
    return true
    }

    public func longValue(): Int64 {
    if (sign == 0) {
        return 0
    }
    let n: Int64 = magnitude.size
    let val: Int64 = magnitude[n - 1] & IMASK
    if (n > 1)        {
            val |= (magnitude[n - 2] & IMASK) {
        << 32
    }
    return (if(sign < 0) { -val } else { val })
    }

    public func max(val: BigInt): BigInt {
    return (if((compareTo(val) > 0)) { this } else { val })
    }

    public func min(val: BigInt): BigInt {
    return (if((compareTo(val) < 0)) { this } else { val })
    }

    public func mod(m: BigInt): BigInt {
    if (m.sign <= 0)        {
            throw new ArithmeticException("BigInteger: modulus is not positive") {
    }
    let biggie: BigInt = this % m
    return (if((biggie.sign >= 0) { biggie } else { biggie.append(m)) })
    }

    public func modInverse(m: BigInt): BigInt {
    if (m.sign < 1)        {
            throw new ArithmeticException("Modulus must be positive") {
    }
    if (m.quickPow2Check())        {
            return modInversePow2(m) {
    }
    let d: BigInt = this % m
    let x: BigInt = BigInt()
    let gcd: BigInt = BigInteger.extEuclid(d, m, x, null)
    if (!gcd == BigInteger.ONE)        {
            throw new ArithmeticException("Numbers not relatively prime.") {
    }
    if (x.compareTo(BigInteger.ZERO) < 0)        {
            x = x.add(m) {
    }
    return x
    }

    public func modInversePow2(m: BigInt): BigInt {
    //        assert m.signum() > 0;
    //        assert m.bitCount() == 1;
    if (!testBit(0))        {
            throw new ArithmeticException("Numbers not relatively prime.") {
    }
    let pow: Int64 = m.bitLength() - 1
    let inv64: Int64 = modInverse64(longValue())
    if (pow < 64)        {
            inv64 &= ((1L << pow) - 1) {
    }
    let x: BigInt = inv64
    if (pow > 64)        {
            BigInteger d = this % m;
            int bitsCorrect = 64;

            do
            {
                BigInteger t = x * d % m;
                x = x * TWO - t % m;
                bitsCorrect <<= 1;
            }
            while (bitsCorrect < pow) {
    }
    if (x.sign < 0)        {
            x = x.add(m) {
    }
    return x
    }

    static public func modInverse32(d: Int64): Int64 {
    // Newton-Raphson division (roughly)
    //        assert d * x == 1;
    roughly)        int x = d;        // d.x == 1 mod 2**3        x *= 2 - d * x;   // d.x == 1 mod 2**6        x *= 2 - d * x;   // d.x == 1 mod 2**12        x *= 2 - d * x;   // d.x == 1 mod 2**24        x *= 2 - d * x;   // d.x == 1 mod 2**48        return  x
    }

    static public func modInverse64(d: Int64): Int64 {
    // Newton's method with initial estimate "correct to 4 bits"
    4 bits"
        long x = d + (((d + 1L) & 4L) << 1);    // d.x == 1 mod 2**4
        x *= 2 - d * x;                         // d.x == 1 mod 2**8
        x *= 2 - d * x;                         // d.x == 1 mod 2**16
        x *= 2 - d * x;                         // d.x == 1 mod 2**32
        x *= 2 - d * x;                         // d.x == 1 mod 2**64
//      assert d * x == 1L;
        return x
    }

    static public func extEuclid(a: BigInt, b: BigInt, u1Out: BigInt, u2Out: BigInt): BigInt {
    let u1: BigInt = BigInteger.ONE
    let u3: BigInt = a
    let v1: BigInt = BigInteger.ZERO
    let v3: BigInt = b
    while (v3.sign > 0)        {
            BigInteger[] q = u3.divideAndRemainder(v3);

            BigInteger tn = u1 - v1.multiply(q[0]) {
        u1 = v1
        v1 = tn
        u3 = v3
        v3 = q[1]
    }
    if (u1Out != null) {
        u1Out.sign = u1.sign;
            u1Out.magnitude = u1.magnitude
    }
    if (u2Out != null)        {
            BigInteger res = u3 - u1 * a.divide(b) {
        ;
            u2Out.sign = res.sign;
            u2Out.magnitude = res.magnitude
    }
    return u3
    }

    static public func zero(x: Array<Int64>) {
    var i = 0
    while (i != x.size) {
        x[i] = 0
        i++
    }
    }

    public func modPow(e: BigInt, m: BigInt): BigInt {
    if (m.sign < 1)        {
            throw new ArithmeticException("Modulus must be positive") {
    }
    if (m == ONE) {
        return ZERO
    }
    if (e.sign == 0) {
        return ONE
    }
    if (sign == 0) {
        return ZERO
    }
    let negExp: Bool = e.sign < 0
    if (negExp)        {
            e = e.negate() {
    }
    let result: BigInt = this.mod(m)
    if (!e == ONE)        {
            if ((m.magnitude[m.magnitude.size - 1] & 1) == 0)
            {
                result = modPowBarrett(result, e, m);
            }
            else
            {
                result = modPowMonty(result, e, m, true) {
        ;
            }
    }
    if (negExp)        {
            result = result.modInverse(m) {
    }
    return result
    }

    static public func modPowBarrett(b: BigInt, e: BigInt, m: BigInt): BigInt {
    let k: Int64 = m.magnitude.size
    let mr: BigInt = ONE.shiftLeft((k + 1) << 5)
    let yu: BigInt = ONE.shiftLeft(k << 6).divide(m)
    // Sliding window from MSW to LSW
    SW to LSW        int extraBits = 0, expLength = e.bitLength()
    while (expLength > EXP_WINDOW_THRESHOLDS[extraBits]) {
        ++extraBits
    }
    let numPowers: Int64 = 1 << extraBits
    let oddPowers: Array<BigInt> = Array<BigInt>(numPowers)
    oddPowers[0] = b
    let b2: BigInt = reduceBarrett(b.square(), m, mr, yu)
    for (i in 0..numPowers) {
        oddPowers[i] = reduceBarrett(oddPowers[i - 1].multiply(b2), m, mr, yu)
    }
    let windowList: Array<Int64> = getWindowList(e.magnitude, extraBits)
    //      assert windowList.size() > 0;
    let window: Int64 = windowList[0]
    let mult: Int64 = window & 0xFF, lastZeroes = window >>> 8
    var y: BigInt
    if (mult == 1) {
        y = b2;
            --lastZeroes
    }
    else        {
            y = oddPowers[mult >>> 1];
        }
    let windowPos: Int64 = 1
    while ((window = windowList[windowPos++]) != -1)        {
            mult = window & 0xFF;

            int bits = lastZeroes + bitLengths[mult];
            for (int j = 0; j < bits; ++j)
            {
                y = reduceBarrett(y.square(), m, mr, yu);
            }

            y = reduceBarrett(y * oddPowers[mult >>> 1], m, mr, yu) {
        lastZeroes = window >>> 8
    }
    for (i in 0..lastZeroes) {
        y = reduceBarrett(y.square(), m, mr, yu)
    }
    return y
    }

    static public func reduceBarrett(x: BigInt, m: BigInt, mr: BigInt, yu: BigInt): BigInt {
    let xLen: Int64 = x.bitLength(), mLen = m.bitLength()
    if (xLen < mLen) {
        return x
    }
    if (xLen - mLen > 1)        {
            int k = m.magnitude.size;

            BigInteger q1 = x.divideWords(k - 1);
            BigInteger q2 = q1 * yu; // TODO Only need partial multiplication here
            BigInteger q3 = q2.divideWords(k + 1);

            BigInteger r1 = x.remainderWords(k + 1);
            BigInteger r2 = q3 * m; // TODO Only need partial multiplication here
            BigInteger r3 = r2.remainderWords(k + 1);

            x = r1 - r3;
            if (x.sign < 0)
            {
                x = x.append(mr);
            }
        }        while (x.compareTo(m) >= 0)        {
            x = x.subtract(m) {
    }
    return x
    }

    static public func modPowMonty(b: BigInt, e: BigInt, m: BigInt, convert: Bool): BigInt {
    let n: Int64 = m.magnitude.size
    let powR: Int64 = 32 * n
    let smallMontyModulus: Bool = m.bitLength() + 2 <= powR
    let mDash: Int64 = m.getMQuote()
    // tmp = this * R mod m
    // R mod m        if (convert)        {
            b = b.shiftLeft(powR).remainder(m);
        }
    let yAccum: Array<Int64> = Array<Int64>(n + 1)
    let zVal: Array<Int64> = b.magnitude
    //        assert zVal.length <= n;
    if (zVal.size < n)        {
            int[] tmp = new int[n];
            System.arraycopy(zVal, 0, tmp, n - zVal.size, zVal.size) {
        ;
            zVal = tmp
    }
    // Sliding window from MSW to LSW
    SW to LSW        int extraBits = 0
    // Filter the common case of small RSA exponents with few bits set
    bits set        if (e.magnitude.size > 1 || e.bitCount() > 2)        {
            int expLength = e.bitLength();
            while (expLength > EXP_WINDOW_THRESHOLDS[extraBits])
            {
                ++extraBits;
            }
        }
    let numPowers: Int64 = 1 << extraBits
    int[][] oddPowers = new int[numPowers][]
    oddPowers[0] = zVal
    let zSquared: Array<Int64> = Arrays.clone(zVal)
    squareMonty(yAccum, zSquared, m.magnitude, mDash, smallMontyModulus)
    for (i in 0..numPowers) {
        oddPowers[i] = Arrays.clone(oddPowers[i - 1])
        multiplyMonty(yAccum, oddPowers[i], zSquared, m.magnitude, mDash, smallMontyModulus)
    }
    let windowList: Array<Int64> = getWindowList(e.magnitude, extraBits)
    //        assert windowList.size() > 0;
    let window: Int64 = windowList[0]
    let mult: Int64 = window & 0xFF, lastZeroes = window >>> 8
    var yVal: Array<Int64>
    if (mult == 1) {
        yVal = zSquared;
            --lastZeroes
    }
    else        {
            yVal = Arrays.clone(oddPowers[mult >>> 1]);
        }
    let windowPos: Int64 = 1
    while ((window = windowList[windowPos++]) != -1)        {
            mult = window & 0xFF;

            int bits = lastZeroes + bitLengths[mult];
            for (int j = 0; j < bits; ++j)
            {
                squareMonty(yAccum, yVal, m.magnitude, mDash, smallMontyModulus);
            }

            multiplyMonty(yAccum, yVal, oddPowers[mult >>> 1], m.magnitude, mDash, smallMontyModulus) {
        lastZeroes = window >>> 8
    }
    for (i in 0..lastZeroes) {
        squareMonty(yAccum, yVal, m.magnitude, mDash, smallMontyModulus)
    }
    if (convert)        {
            // Return y * R^(-1) mod m
            reduceMonty(yVal, m.magnitude, mDash) {
    }
    else if (smallMontyModulus && compareTo(0, yVal, 0, m.magnitude) >= 0)        {
            subtract(0, yVal, 0, m.magnitude);
        }
    return BigInt(1, yVal)
    }

    static public func getWindowList(mag: Array<Int64>, extraBits: Int64): Array<Int64> {
    let v: Int64 = mag[0]
    //        assert v != 0;
    let leadingBits: Int64 = bitLen(v)
    let resultSize: Int64 = (((mag.size - 1) << 5) + leadingBits) / (1 + extraBits) + 2
    let result: Array<Int64> = Array<Int64>(resultSize)
    let resultPos: Int64 = 0
    let bitPos: Int64 = 33 - leadingBits
    v <<= bitPos
    let mult: Int64 = 1, multLimit = 1 << extraBits
    let zeroes: Int64 = 0
    let i: Int64 = 0
    while ()        {
            for () {
        if (mult < multLimit)                {
                    mult = (mult << 1) | (v >>> 31) {
        }
        else if (v < 0)                {
                    result[resultPos++] = createWindowEntry(mult, zeroes);
                    mult = 1;
                    zeroes = 0;
                }
        else                {
                    ++zeroes;
                }
        v <<= 1
        }

            if (++i == mag.size)
            {                result[resultPos++] = createWindowEntry(mult, zeroes)
        break
        }

            v = mag[i];
            bitPos = 0
        bitPos < 32; ++bitPos
    }
    result[resultPos] = -1
    return result
    }

    static public func createWindowEntry(mult: Int64, zeroes: Int64): Int64 {
    while ((mult & 1) == 0) {
        mult >>>= 1
        ++zeroes
    }
    return mult | (zeroes << 8)
    }

    static public func square(w: Array<Int64>, x: Array<Int64>): Array<Int64> {
    // Note: this method allows w to be only (2 * x.Length - 1) words if result will fit
    //        if (w.length != 2 * x.length)
    //        {
    //            throw new IllegalArgumentException("no I don't think so...");
    //        }
    will fit        long c
    let wBase: Int64 = w.size - 1
    var i = x.size - 1
    while (i != 0) {
        let v: Int64 = x[i] & IMASK
        c = v * v + (w[wBase] & IMASK)
        w[wBase] = (int)c
        c >>>= 32
        var j = i - 1
        while (j >= 0) {
            let prod: Int64 = v * (x[j] & IMASK)
            c += (w[--wBase] & IMASK) + ((prod << 1) & IMASK)
            w[wBase] = (int)c
            c = (c >>> 32) + (prod >>> 31)
            --j
        }
        c += w[--wBase] & IMASK
        w[wBase] = (int)c
        if (--wBase >= 0)            {
                w[wBase] = (int)(c >> 32) {
        }
        wBase += i
        --i
    }
    c = x[0] & IMASK
    c = c * c + (w[wBase] & IMASK)
    w[wBase] = (int)c
    if (--wBase >= 0)        {
            w[wBase] += (int)(c >> 32) {
    }
    return w
    }

    static public func multiply(x: Array<Int64>, y: Array<Int64>, z: Array<Int64>): Array<Int64> {
    let i: Int64 = z.size
    if (i < 1) {
        return x
    }
    let xBase: Int64 = x.size - y.size
    while ()        {
            long a = z[--i] & IMASK) {
        val += a * (y[j] & IMASK) + (x[xBase + j] & IMASK)
        x[xBase + j] = (int)val
        val >>>= 32
        }

            --xBase;

            if (i < 1)
            {                if (xBase >= 0)                {
                    x[xBase] = (int)val;
                }
        break
        }

            x[xBase] = (int)val
        long val = 0;

            for (int j = y.size - 1; j >= 0; j--
    }
    return x
    }

    public func getMQuote(): Int64 {
    if (mQuote != 0) {
        return mQuote; // already calculated
    }
    //        assert this.sign > 0;
    let d: Int64 = -magnitude[magnitude.size - 1]
    //        assert (d & 1) != 0;
    return mQuote = modInverse32(d)
    }

    static public func reduceMonty(x: Array<Int64>, m: Array<Int64>, mDash: Int64) {
    // NOTE: Not a general purpose reduction (which would allow x up to twice the bitlength of m)
    //        assert x.length == m.length;
    th of m)        int n = m.size;        for (int i = n - 1
    i >= 0
    --i)        {
            int x0 = x[n - 1];

            long t = (x0 * mDash) & IMASK;

            long carry = t * (m[n - 1] & IMASK) + (x0 & IMASK);
//          assert (int)carry == 0;
            carry >>>= 32;

            for (int j = n - 2; j >= 0; --j)
            {
                carry += t * (m[j] & IMASK) + (x[j] & IMASK);
                x[j + 1] = (int)carry;
                carry >>>= 32;
            }

            x[0] = (int)carry;
//            assert carry >>> 32 == 0;
        }
    if (compareTo(0, x, 0, m) >= 0)        {
            subtract(0, x, 0, m) {
    }
    }

    static public func multiplyMonty(a: Array<Int64>, x: Array<Int64>, y: Array<Int64>, m: Array<Int64>, mDash: Int64, smallMontyModulus: Bool) {
    let n: Int64 = m.size
    let y_0: Int64 = y[n - 1] & IMASK
    // 1. a = 0 (Notation: a = (a_{n} a_{n-1} ... a_{0})_{b} )
    // 2.1 u = ((a[0] + (x[i] * y[0]) * mDash) mod b
    // 2.2 a = (a + x_i * y + u * m) / b
    //            assert (int)carry == 0;
    0})_{b} )
        for (int i = 0; i <= n; i++)
        {            a[i] = 0;        }

        // 2. for i from 0 to (n - 1) do the following:
        for (int i = n; i > 0; i--)
        {            long a0 = a[n] & IMASK;            long x_i = x[i - 1] & IMASK;            long prod1 = x_i * y_0;            long carry = (prod1 & IMASK) + a0; mDash) mod b            long u = ((int)carry * mDash) & IMASK; + u * m) / b            long prod2 = u * (m[n - 1] & IMASK);            carry += (prod2 & IMASK);            carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32);            for (int j = n - 2; j >= 0; j--)            {
                prod1 = x_i * (y[j] & IMASK);
                prod2 = u * (m[j] & IMASK);

                carry += (prod1 & IMASK) + (prod2 & IMASK) + (a[j + 1] & IMASK);
                a[j + 2] = (int)carry;
                carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32);
            }
    carry += (a[0] & IMASK);            a[1] = (int)carry;            a[0] = (int)(carry >>> 32);        }

        // 3. if x >= m the x = x - m
        if (!smallMontyModulus && compareTo(0, a, 0, m) >= 0)
        {            subtract(0, a, 0, m);        }

        // put the result in x
        Array::copyOf(a,  n)
    }

    static public func squareMonty(a: Array<Int64>, x: Array<Int64>, m: Array<Int64>, mDash: Int64, smallMontyModulus: Bool) {
    let n: Int64 = m.size
    let x0: Int64 = x[n - 1] & IMASK
    {
            long carry = x0 * x0;
            long u = ((int)carry * mDash) & IMASK;

            long prod1, prod2 = u * (m[n - 1] & IMASK);
            carry += (prod2 & IMASK);
//            assert (int)carry == 0;
            carry = (carry >>> 32) + (prod2 >>> 32);
//            assert carry <= (IMASK << 1);

            for (int j = n - 2; j >= 0; --j)
            {
                prod1 = x0 * (x[j] & IMASK);
                prod2 = u * (m[j] & IMASK);

                carry += ((prod1 << 1) & IMASK) + (prod2 & IMASK);
                a[j + 2] = (int)carry;
                carry = (carry >>> 32) + (prod1 >>> 31) + (prod2 >>> 32);
            }

            a[1] = (int)carry;
            a[0] = (int)(carry >>> 32);
        }
    var i = n - 2
    while (i >= 0) {
        let a0: Int64 = a[n]
        let u: Int64 = (a0 * mDash) & IMASK
        let carry: Int64 = u * (m[n - 1] & IMASK) + (a0 & IMASK)
        //            assert (int)carry == 0;
        carry >>>= 32
        var j = n - 2
        while (j > i) {
            carry += u * (m[j] & IMASK) + (a[j + 1] & IMASK)
            a[j + 2] = (int)carry
            carry >>>= 32
            --j
        }
        let xi: Int64 = x[i] & IMASK
        {
                long prod1 = xi * xi;
                long prod2 = u * (m[i] & IMASK);

                carry += (prod1 & IMASK) + (prod2 & IMASK) + (a[i + 1] & IMASK);
                a[i + 2] = (int)carry;
                carry = (carry >>> 32) + (prod1 >>> 32) + (prod2 >>> 32);
            }
        var j = i - 1
        while (j >= 0) {
            let prod1: Int64 = xi * (x[j] & IMASK)
            let prod2: Int64 = u * (m[j] & IMASK)
            carry += ((prod1 << 1) & IMASK) + (prod2 & IMASK) + (a[j + 1] & IMASK)
            a[j + 2] = (int)carry
            carry = (carry >>> 32) + (prod1 >>> 31) + (prod2 >>> 32)
            --j
        }
        carry += (a[0] & IMASK)
        a[1] = (int)carry
        a[0] = (int)(carry >>> 32)
        --i
    }
    if (!smallMontyModulus && compareTo(0, a, 0, m) >= 0)        {
            subtract(0, a, 0, m) {
    }
    Array::copyOf(a,  n)
    }

    public func negate(): BigInt {
    if (sign == 0) {
        return this
    }
    return BigInt(-sign, magnitude)
    }

    public func not(): BigInt {
    return add(ONE).negate()
    }

    public func pow(exp: Int64): BigInt {
    if (exp <= 0)        {
            if (exp < 0)
                throw new ArithmeticException("Negative exponent") {
        ;

            return ONE
    }
    if (sign == 0) {
        return this
    }
    if (quickPow2Check())        {
            long powOf2 = (long)exp * (bitLength() - 1);
            if (powOf2 > Integer.MAX_VALUE)
            {
                throw new ArithmeticException("Result too large");
            }
            return ONE.shiftLeft((int)powOf2) {
    }
    let y: BigInt = BigInteger.ONE, z = this
    while (exp != 0)        {
            if ((exp & 0x1) == 1)
            {
                y = y * z;
            }
            exp >>= 1;
            if (exp != 0)
            {
                z = z.multiply(z) {
        }
    }
    return y
    }

    static public func probablePrime(bitLength: Int64, random: Random): BigInt {
    return BigInt(bitLength, 100, random)
    }

    public func remainder(m: Int64): Int64 {
    let acc: Int64 = 0
    for (pos in 0..magnitude.size) {
        acc = (acc << 32 | ((long)magnitude[pos] & 0xffffffffL)) % m
    }
    return acc.toInt64()
    }

    public func lastNBits(n: Int64): Array<Int64> {
    if (n < 1) {
        return ZERO_MAGNITUDE
    }
    let numWords: Int64 = (n + 31) / 32
    numWords = min(numWords, this.magnitude.size)
    let result: Array<Int64> = Array<Int64>(numWords)
    Array::copyOf(this.magnitude,  numWords)
    let excessBits: Int64 = (numWords << 5) - n
    if (excessBits > 0)        {
            result[0] &= (-1 >>> excessBits) {
    }
    return result
    }

    public func divideWords(w: Int64): BigInt {
    //        assert w >= 0;
    let n: Int64 = magnitude.size
    if (w >= n) {
        return ZERO
    }
    let mag: Array<Int64> = Array<Int64>(n - w)
    Array::copyOf(magnitude,  n - w)
    return BigInt(sign, mag)
    }

    public func remainderWords(w: Int64): BigInt {
    //        assert w >= 0;
    let n: Int64 = magnitude.size
    if (w >= n) {
        return this
    }
    let mag: Array<Int64> = Array<Int64>(w)
    Array::copyOf(magnitude,  w)
    return BigInt(sign, mag)
    }

    static public func shiftLeft(mag: Array<Int64>, n: Int64): Array<Int64> {
    let nInts: Int64 = n >>> 5
    let nBits: Int64 = n & 0x1f
    let magLen: Int64 = mag.size
    int newMag[] = null
    if (nBits == 0)        {
            newMag = new int[magLen + nInts];
            System.arraycopy(mag, 0, newMag, 0, magLen) {
    }
    else        {
            int i = 0;
            int nBits2 = 32 - nBits;
            int highBits = mag[0] >>> nBits2;

            if (highBits != 0)
            {
                newMag = new int[magLen + nInts + 1];
                newMag[i++] = highBits;
            }
            else
            {
                newMag = new int[magLen + nInts];
            }

            int m = mag[0];
            for (int j = 0; j < magLen - 1; j++)
            {
                int next = mag[j + 1];

                newMag[i++] = (m << nBits) | (next >>> nBits2);
                m = next;
            }

            newMag[i] = mag[magLen - 1] << nBits;
        }
    return newMag
    }

    static public func shiftLeftOneInPlace(x: Array<Int64>, carry: Int64): Int64 {
    //        assert carry == 0 || carry == 1;
    let pos: Int64 = x.size
    while (--pos >= 0)        {
            int val = x[pos];
            x[pos] = (val << 1) {
        | carry
        carry = val >>> 31
    }
    return carry
    }

    static public func shiftRightInPlace(start: Int64, mag: Array<Int64>, n: Int64) {
    let nInts: Int64 = (n >>> 5) + start
    let nBits: Int64 = n & 0x1f
    let magEnd: Int64 = mag.size - 1
    if (nInts != start)        {
            int delta = (nInts - start);

            for (int i = magEnd; i >= nInts; i--)
            {
                mag[i] = mag[i - delta];
            }
            for (int i = nInts - 1; i >= start; i--) {
        mag[i] = 0;
            }
    }
    if (nBits != 0)        {
            int nBits2 = 32 - nBits;
            int m = mag[magEnd];

            for (int i = magEnd; i >= nInts + 1; i--)
            {
                int next = mag[i - 1];

                mag[i] = (m >>> nBits) | (next << nBits2) {
        ;
                m = next;
            }

            mag[nInts] >>>= nBits
    }
    }

    static public func shiftRightOneInPlace(start: Int64, mag: Array<Int64>) {
    let magEnd: Int64 = mag.size - 1
    let m: Int64 = mag[magEnd]
    var i = magEnd
    while (i > start) {
        let next: Int64 = mag[i - 1]
        mag[i] = (m >>> 1) | (next << 31)
        m = next
        i--
    }
    mag[start] >>>= 1
    }

    public func shiftRight(n: Int64): BigInt {
    if (n == 0) {
        return this
    }
    if (n < 0)        {
            return shiftLeft( -n) {
    }
    if (n >= bitLength())        {
            return (this.sign < 0 ? valueOf( -1) : BigInteger.ZERO) {
    }
    let res: Array<Int64> = Array<Int64>(this.magnitude.size)
    Array::copyOf(this.magnitude,  res.size)
    shiftRightInPlace(0, res, n)
    return BigInt(this.sign, res)
    // TODO Port C# version's optimisations...
    }

    public func signum(): Int64 {
    return sign
    }

    static public func subtract(xStart: Int64, x: Array<Int64>, yStart: Int64, y: Array<Int64>): Array<Int64> {
    let iT: Int64 = x.size
    let iV: Int64 = y.size
    var m: Int64
    let borrow: Int64 = 0
    while (true) {
        m = ((long)x[--iT] & IMASK) - ((long)y[--iV] & IMASK) + borrow
        x[iT] = (int)m
        //            borrow = (m < 0) ? -1 : 0;
        borrow = (int)(m >> 63)
        if (!(iV > yStart)) {
            break
        }
    }
    if (borrow != 0)        {
            while (--x[--iT] == -1) {
        }
    }
    return x
    }

    public func toByteArray(): Array<Int8> {
    if (sign == 0) {
        return Array<Int8>(1)
    }
    let bitLength: Int64 = bitLength()
    let bytes: Array<Int8> = Array<Int8>(bitLength / 8 + 1)
    let magIndex: Int64 = magnitude.size
    let bytesIndex: Int64 = bytes.size
    if (sign > 0)        {
            while (magIndex > 1)
            {
                int mag = magnitude[--magIndex];
                bytes[--bytesIndex] = (byte) mag;
                bytes[--bytesIndex] = (byte)(mag >>> 8);
                bytes[--bytesIndex] = (byte)(mag >>> 16);
                bytes[--bytesIndex] = (byte)(mag >>> 24);
            }

            int lastMag = magnitude[0];
            while ((lastMag & 0xFFFFFF00) != 0)
            {
                bytes[--bytesIndex] = (byte) lastMag;
                lastMag >>>= 8;
            }

            bytes[--bytesIndex] = (byte) {
        lastMag
    }
    else        {
            boolean carry = true;

            while (magIndex > 1)
            {
                int mag = ~magnitude[--magIndex];

                if (carry)
                {
                    carry = (++mag == 0);
                }

                bytes[--bytesIndex] = (byte) mag;
                bytes[--bytesIndex] = (byte)(mag >>> 8);
                bytes[--bytesIndex] = (byte)(mag >>> 16);
                bytes[--bytesIndex] = (byte)(mag >>> 24);
            }

            int lastMag = magnitude[0];

            if (carry)
            {
                // Never wraps because magnitude[0] != 0
                --lastMag;
            }

            while ((lastMag & 0xFFFFFF00) != 0)
            {
                bytes[--bytesIndex] = (byte) ~lastMag;
                lastMag >>>= 8;
            }

            bytes[--bytesIndex] = (byte) ~lastMag;

            if (bytesIndex > 0)
            {
                bytes[--bytesIndex] = (byte)0xFF;
            }
        }
    return bytes
    }

    public func xor(val: BigInt): BigInt {
    if (this.sign == 0) {
        return val
    }
    if (val.sign == 0) {
        return this
    }
    let aMag: Array<Int64> = (if(this.sign > 0) { this.magnitude } else { this.append(ONE).magnitude })
    let bMag: Array<Int64> = (if(val.sign > 0) { val.magnitude } else { val.append(ONE).magnitude })
    let resultNeg: Bool = (sign < 0 && val.sign >= 0) || (sign >= 0 && val.sign < 0)
    let resultLength: Int64 = max(aMag.size, bMag.size)
    let resultMag: Array<Int64> = Array<Int64>(resultLength)
    let aStart: Int64 = resultMag.size - aMag.size
    let bStart: Int64 = resultMag.size - bMag.size
    for (i in 0..resultMag.size) {
        let aWord: Int64 = (if(i >= aStart) { aMag[i - aStart] } else { 0 })
        let bWord: Int64 = (if(i >= bStart) { bMag[i - bStart] } else { 0 })
        if (this.sign < 0) {
            aWord = ~aWord
        }
        if (val.sign < 0) {
            bWord = ~bWord
        }
        resultMag[i] = aWord ^ bWord
        if (resultNeg) {
            resultMag[i] = ~resultMag[i]
        }
    }
    let result: BigInt = BigInt(1, resultMag)
    if (resultNeg)        {
            result = result.not() {
    }
    return result
    }

    public func or(value: BigInt): BigInt {
    if (this.sign == 0) {
        return value
    }
    if (value.sign == 0) {
        return this
    }
    let aMag: Array<Int64> = (if(this.sign > 0) { this.magnitude } else { this.append(ONE).magnitude })
    let bMag: Array<Int64> = (if(value.sign > 0) { value.magnitude } else { value.append(ONE).magnitude })
    let resultNeg: Bool = sign < 0 || value.sign < 0
    let resultLength: Int64 = max(aMag.size, bMag.size)
    let resultMag: Array<Int64> = Array<Int64>(resultLength)
    let aStart: Int64 = resultMag.size - aMag.size
    let bStart: Int64 = resultMag.size - bMag.size
    for (i in 0..resultMag.size) {
        let aWord: Int64 = (if(i >= aStart) { aMag[i - aStart] } else { 0 })
        let bWord: Int64 = (if(i >= bStart) { bMag[i - bStart] } else { 0 })
        if (this.sign < 0) {
            aWord = ~aWord
        }
        if (value.sign < 0) {
            bWord = ~bWord
        }
        resultMag[i] = aWord | bWord
        if (resultNeg) {
            resultMag[i] = ~resultMag[i]
        }
    }
    let result: BigInt = BigInt(1, resultMag)
    if (resultNeg)        {
            result = result.not() {
    }
    return result
    }

    public func setBit(n: Int64): BigInt {
    if (n < 0)        {
            throw new ArithmeticException("Bit address less than zero") {
    }
    if (testBit(n)) {
        return this
    }
    // TODO Handle negative values and zero
    and zero        if (sign > 0 && n < (bitLength() - 1))        {
            return flipExistingBit(n);
        }
    return or(ONE.shiftLeft(n))
    }

    public func clearBit(n: Int64): BigInt {
    if (n < 0)        {
            throw new ArithmeticException("Bit address less than zero") {
    }
    if (!testBit(n)) {
        return this
    }
    // TODO Handle negative values
    ve values        if (sign > 0 && n < (bitLength() - 1))        {
            return flipExistingBit(n);
        }
    return andNot(ONE.shiftLeft(n))
    }

    public func flipBit(n: Int64): BigInt {
    if (n < 0)        {
            throw new ArithmeticException("Bit address less than zero") {
    }
    // TODO Handle negative values and zero
    and zero        if (sign > 0 && n < (bitLength() - 1))        {
            return flipExistingBit(n);
        }
    return xor(ONE.shiftLeft(n))
    }

    public func flipExistingBit(n: Int64): BigInt {
    let mag: Array<Int64> = Array<Int64>(this.magnitude.size)
    Array::copyOf(this.magnitude,  mag.size)
    mag[mag.size - 1 - (n >>> 5)] ^= (1 << (n & 31))
    // Flip 0 bit to 1
    //mag[mag.Length - 1 - (n / 32)] |= (1 << (n % 32));
    % 32));        return BigInt(this.sign, mag)
    }

    public func toString(): String {
    return toString(10)
    }

    static public func appendZeroExtendedString(sb: StringBuilder, s: String, minLength: Int64) {
    for (len in 0..minLength) {
        sb.append('0')
    }
    sb.append(s)
    }

    static public func valueOf(val: Int64): BigInt {
    if (val >= 0 && val < SMALL_CONSTANTS.size)        {
            return SMALL_CONSTANTS[(int) {
        val]
    }
    return createValueOf(val)
    }

    static public func createValueOf(val: Int64): BigInt {
    if (val < 0)        {
            if (val == Long.MIN_VALUE)
            {
                return valueOf(~val).not();
            }

            return valueOf(-val).negate() {
    }
    // store val into a byte array
    yte array        byte[] b = new byte[8]
    for (i in 0..8) {
        b[7 - i] = (byte)val
        val >>= 8
    }
    return BigInt(b)
    }

    public func getLowestSetBit(): Int64 {
    if (this.sign == 0) {
        return -1
    }
    return getLowestSetBitMaskFirst(-1)
    }

    public func getLowestSetBitMaskFirst(firstWordMask: Int64): Int64 {
    let w: Int64 = magnitude.size, offset = 0
    let word: Int64 = magnitude[--w] & firstWordMask
    //        assert magnitude[0] != 0;
    while (word == 0)        {
            word = magnitude[--w];
            offset += 32;
        }        while ((word & 0xFF) == 0)        {
            word >>>= 8;
            offset += 8;
        }        while ((word & 1) == 0) {
        word >>>= 1
        ++offset
    }
    return offset
    }

    public func testBit(n: Int64): Bool {
    if (n < 0)        {
            throw new ArithmeticException("Bit position must not be negative") {
    }
    if (sign < 0)        {
            return !not().testBit(n) {
    }
    let wordNum: Int64 = n / 32
    if (wordNum >= magnitude.size) {
        return false
    }
    let word: Int64 = magnitude[magnitude.size - 1 - wordNum]
    return ((word >> (n % 32)) & 1) > 0
    }

}