// HawkEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.HawkEngine
// 模块: bouncycastle::pqc::crypto::hawk

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Longs
use bouncycastle::util::Pack

class HawkEngine {

    static public func parity(logn: Int64, f: Array<Int8>): Int64 {
    let n: Int64 = 1 << logn
    let pp: Int64 = 0
    for (u in 0..n) {
        pp += f[u]
    }
    return pp & 1
    }

    static public func fxrOf(j: Int64): Int64 {
    return ((long)j << 32)
    }

    static public func fxrInv(y: Int64): Int64 {
    // Check for division by zero
    by zero        if (y == 0)        {
            throw new ArithmeticException("Division by zero in fxrInv");
        }
    return innerFxrDiv(1L << 32, y)
    }

    static public func innerFxrDiv(x: Int64, y: Int64): Int64 {
    // Handle division by zero
    by zero        if (y == 0)        {
            throw new ArithmeticException("Division by zero");
        }
    // * Get absolute values and signs. From now on, we can suppose
         * that x and y fit on 63 bits (we ignore edge conditions).
    // long sx = x >>> 63;
    // Use unsigned shift for sign extraction
    x = (x ^ -sx) + sx
    let sy: Int64 = y >>> 63
    // Use unsigned shift for sign extraction
    y = (y ^ -sy) + sy
    // * Do a bit by bit division, assuming that the quotient fits.
         * The numerator starts at x*2^31, and is shifted one bit a time.
    // long q = 0;
    let num: Int64 = x >>> 31
    // Use unsigned shift
    // First loop: bits 63 to 33
    63 to 33        for (int i = 63; i >= 33; i--)        {
            long diff = num - y;
            long b = 1 - (diff >>> 63);  // Use unsigned shift for sign bit
            q |= b << i;
            num -= y & -b;
            num <<= 1;
            num |= (x >>> (i - 33)) & 1;
        }
    // Second loop: bits 32 to 0
    s 32 to 0        for (int i = 32; i >= 0; i--)        {
            long diff = num - y;
            long b = 1 - (diff >>> 63);  // Use unsigned shift for sign bit
            q |= b << i;
            num -= y & -b;
            num <<= 1;
        }
    // * Rounding: if the remainder is at least y/2 (scaled), we add
         * 2^(-32) to the quotient.
    // long diff = num - y;
    let b: Int64 = 1 - (diff >>> 63)
    // Use unsigned shift for sign bit
    q += b
    // * Sign management: if the original x and y had different signs,
         * then we must negate the quotient.
    // sx ^= sy;
    q = (q ^ -sx) + sx
    return q
    }

    static public func makeFgZero(logn: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, tmp: Array<Int64>, tmpOff: Int64) {
    let n: Int64 = 1 << logn
    let prime: SmallPrime = PRIMES[0]
    // Use first prime
    // Split tmp buffer into three segments
    segments        int ft = tmpOff
    let gt: Int64 = ft + n
    let gm: Int64 = gt + n
    polyMpSetSmall(logn, tmp, ft, f, fOff, (int)prime.p)
    polyMpSetSmall(logn, tmp, gt, g, gOff, (int)prime.p)
    mpMkgm(logn, tmp, gm, (int)prime.g, (int)prime.p, (int)prime.p0i)
    mpNTT(logn, tmp, ft, tmp, gm, (int)prime.p, (int)prime.p0i)
    mpNTT(logn, tmp, gt, tmp, gm, (int)prime.p, (int)prime.p0i)
    }

    static public func polyMpSetSmall(logn: Int64, d: Array<Int64>, dOff: Int64, f: Array<Int8>, fOff: Int64, p: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        d[u + dOff] = mp_set(f[fOff + u], p)
    }
    }

    static public func mpMkgm(logn: Int64, gm: Array<Int64>, gmOff: Int64, g: Int64, p: Int64, p0i: Int64) {
    let n: Int64 = 1 << logn
    // Precompute g^(2^(10-logn))
    10-logn))        for (int j = logn; j < 10; j++)        {
            g = mpMontyMul(g, g, p, p0i);
        }
    int k = 10 - logn;        int x1 = mpR(p);        int u = 0;        while (true)        {
            int v = REV10[u << k];
            gm[v + gmOff] = x1;
            u++;
            if (u >= n)
            {
                break;
            }
            x1 = mpMontyMul(x1, g, p, p0i);
        }
    }

    static public func mpR(p: Int64): Int64 {
    return -(p << 1)
    // Equivalent to 2^32 - 2p
    }

    static public func mpNTT(logn: Int64, a: Array<Int64>, aOff: Int64, gm: Array<Int64>, gmOff: Int64, p: Int64, p0i: Int64) {
    if (logn == 0) {
        return
    }
    let t: Int64 = 1 << logn
    for (lm in 0..logn) {
        let m: Int64 = 1 << lm
        let ht: Int64 = t >>> 1
        let v0: Int64 = 0
        for (u in 0..m) {
            let s: Int64 = gm[gmOff + u + m]
            for (v in 0..ht) {
                let k1: Int64 = v0 + v
                let k2: Int64 = k1 + ht
                let x1: Int64 = a[aOff + k1]
                let x2: Int64 = mpMontyMul(a[aOff + k2], s, p, p0i)
                a[aOff + k1] = mpAdd(x1, x2, p)
                a[aOff + k2] = mpSub(x1, x2, p)
            }
            v0 += t
        }
        t = ht
    }
    }

    static public func mp_set(v: Int64, p: Int64): Int64 {
    let w: Int64 = v
    return w + (p & tbmask(w))
    }

    static public func mpAdd(a: Int64, b: Int64, p: Int64): Int64 {
    let d: Int64 = a + b - p
    return d + (p & tbmask(d))
    }

    static public func mpSub(a: Int64, b: Int64, p: Int64): Int64 {
    let d: Int64 = a - b
    return d + (p & tbmask(d))
    }

    static public func mpMontyMul(a: Int64, b: Int64, p: Int64, p0i: Int64): Int64 {
    let z: Int64 = a * (long)b.toInt64()
    let w: Int64 = (z * p0i) & 0xFFFFFFFFL
    let temp: Int64 = z + w * (long)p
    let d: Int64 = (temp >>> 32) - p.toInt64()
    return d + (p & tbmask(d))
    }

    static public func mpNorm(x: Int64, p: Int64): Int64 {
    let halfP: Int64 = p >>> 1
    let diff: Int64 = halfP - x
    //(((long)(halfP - x)) & 0xFFFFFFFFL);
    let mask: Int64 = tbmask(diff)
    return x - (p & mask)
    }

    static public func zintRebuildCRT(xx: Array<Int64>, xOff: Int64, xlen: Int64, n: Int64, numSets: Int64, normalizeSigned: Int64, tmp: Array<Int64>, tmpOff: Int64, primes: Array<SmallPrime>) {
    let uu: Int64 = 0
    tmp[tmpOff] = (int)primes[0].p
    for (u in 0..xlen) {
        let prime: SmallPrime = primes[u]
        let p: Int64 = prime.p.toInt64()
        let p0i: Int64 = prime.p0i.toInt64()
        let R2: Int64 = prime.R2.toInt64()
        let s: Int64 = prime.s.toInt64()
        uu += n
        let kk: Int64 = 0
        for (k in 0..numSets) {
            for (v in 0..n) {
                let xp: Int64 = xx[xOff + kk + v + uu]
                let xq: Int64 = zintModSmallUnsigned(xx, xOff + kk + v, u, n, p, p0i, R2)
                let xr: Int64 = mpMontyMul(s, mpSub(xp, xq, p), p, p0i)
                zintAddMulSmall(xx, xOff + kk + v, u, n, tmp, tmpOff, xr)
            }
            kk += n * xlen
        }
        tmp[tmpOff + u] = zintMulSmall(tmp, tmpOff, u, p)
    }
    if (normalizeSigned != 0)        {
            int kk = 0;
            for (int k = 0; k < numSets; k++)
            {
                for (int v = 0; v < n; v++)
                {
                    zintNormZero(xx, xOff + kk + v, xlen, n, tmp, tmpOff) {
        ;
                }
                kk += n * xlen;
            }
    }
    }

    static public func mpHalf(a: Int64, p: Int64): Int64 {
    return (a + (p & -(a & 1))) >>> 1
    }

    static public func zintAddMulSmall(x: Array<Int64>, offset: Int64, len: Int64, stride: Int64, y: Array<Int64>, yOff: Int64, s: Int64) {
    let cc: Int64 = 0
    let index: Int64 = offset
    for (u in 0..len) {
        let xw: Int64 = x[index]
        let yw: Int64 = y[yOff + u]
        let z: Int64 = yw * s + xw + cc
        x[index] = (int)z & 0x7FFFFFFF
        cc = z >>> 31
        index += stride
    }
    x[index] = (int)cc
    }

    static public func zintMulSmall(x: Array<Int64>, xOff: Int64, len: Int64, s: Int64): Int64 {
    let cc: Int64 = 0
    for (u in 0..len) {
        let z: Int64 = x[xOff + u] * s + cc.toInt64()
        x[xOff + u] = (int)z & 0x7FFFFFFF
        cc = z >>> 31
    }
    return cc.toInt64()
    }

    static public func zintNormZero(x: Array<Int64>, offset: Int64, len: Int64, stride: Int64, p: Array<Int64>, pOff: Int64) {
    // * Compare x with p/2. We use the shifted version of p, and p
         * is odd, so we really compare with (p-1)/2; we want to perform
         * the subtraction if and only if x > (p-1)/2.
    // int r = 0;
    let bb: Int64 = 0
    // Start from the most significant word and move backwards
    backwards        int currentOffset = offset + (len - 1) * stride
    var u = len - 1
    while (u >= 0) {
        // 
        // Get the two words to compare in wx and wp (both over             * 31 bits exactly).             */            int wx = x[currentOffset];
        let wp: Int64 = (p[pOff + u] >>> 1) | (bb << 30)
        // Use unsigned shift
        bb = p[pOff + u] & 1
        // * We set cc to -1, 0 or 1, depending on whether wp is
             * lower than, equal to, or greater than wx.
        // int cc = wp - wx;
        cc = ((-cc) >>> 31) | -(cc >>> 31)
        // Use unsigned shifts
        // * If r != 0 then it is either 1 or -1, and we keep its
             * value. Otherwise, if r = 0, then we replace it with cc.
        // r |= cc & ((r & 1) - 1);
        // Move to next (less significant) word
        ificant) word            currentOffset -= stride
        u--
    }
    // * At this point, r = -1, 0 or 1, depending on whether (p-1)/2
         * is lower than, equal to, or greater than x. We thus want to
         * do the subtraction only if r = -1.
    // int cc = 0;
    let m: Int64 = tbmask(r)
    // Reset to least significant word
    cant word        currentOffset = offset
    for (j in 0..len) {
        let xw: Int64 = x[currentOffset]
        let w: Int64 = xw - p[pOff + j] - cc
        cc = w >>> 31
        // Use unsigned shift for carry
        xw ^= ((w & 0x7FFFFFFF) ^ xw) & m
        x[currentOffset] = xw
        currentOffset += stride
    }
    }

    static public func fxrLt(x: Int64, y: Int64): Bool {
    return Longs.compareUnsigned(x, y) < 0
    }

    static public func makeFgStep(prof: HawkParameters, lognTop: Int64, depth: Int64, tmp: Array<Int64>, tmpOff: Int64) {
    let logn: Int64 = lognTop - depth
    let n: Int64 = 1 << logn
    let hn: Int64 = n >>> 1
    let slen: Int64 = prof.maxBlSmall[depth]
    let tlen: Int64 = prof.maxBlSmall[depth + 1]
    // * Layout:
         *   fd    output f' (hn*tlen)
         *   gd    output g' (hn*tlen)
         *   fs    source (n*slen)
         *   gs    source (n*slen)
         *   t1    NTT support (n)
         *   t2    extra (max(n, slen - n))
    // int fdStart = 0;
    let gdStart: Int64 = fdStart + hn * tlen
    let fsStart: Int64 = gdStart + hn * tlen
    let gsStart: Int64 = fsStart + n * slen
    let t1Start: Int64 = gsStart + n * slen
    let t2Start: Int64 = t1Start + n
    // Move source polynomials to their segments
    segments        Array::copyOf(tmp,  2 * n * slen)
    // * First slen words: we use the input values directly, and apply
         * inverse NTT as we go, so that we get the sources in RNS (non-NTT).
    // for (int u = 0; u < slen; u++)        {
            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;

            int fsOffset = fsStart + u * n;
            int gsOffset = gsStart + u * n;
            int fdOffset = fdStart + u * hn;
            int gdOffset = gdStart + u * hn;

            // Compute f' and g' for this prime
            for (int v = 0; v < hn; v++)
            {
                int idx1 = 2 * v;
                int idx2 = 2 * v + 1;

                int fProd = mpMontyMul(tmp[tmpOff + fsOffset + idx1], tmp[tmpOff + fsOffset + idx2], (int)p, (int)p0i);
                tmp[tmpOff + fdOffset + v] = mpMontyMul(fProd, (int)R2, (int)p, (int)p0i);

                int gProd = mpMontyMul(tmp[tmpOff + gsOffset + idx1], tmp[tmpOff + gsOffset + idx2], (int)p, (int)p0i);
                tmp[tmpOff + gdOffset + v] = mpMontyMul(gProd, (int)R2, (int)p, (int)p0i);
            }

            // Apply inverse NTT to source polynomials
            mpMkigm(logn, tmp, tmpOff + t1Start, (int)prime.ig, p, p0i);
            mpINTT(logn, tmp, tmpOff + fsOffset, tmp, tmpOff + t1Start, p, p0i);
            mpINTT(logn, tmp, tmpOff + gsOffset, tmp, tmpOff + t1Start, p, p0i);
        }
    // * Now that fs and gs are in RNS, rebuild their plain integer
         * coefficients.
    // zintRebuildCRT(tmp, tmpOff + fsStart, slen, n, 2, 1, tmp, tmpOff + t1Start, PRIMES);
    // Process remaining primes
    ng primes        for (int u = slen; u < tlen; u++)        {
            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;
            int Rx = mpRx31(slen, p, p0i, R2);

            int fdOffset = fdStart + u * hn;
            int gdOffset = gdStart + u * hn;
            int[] gm = new int[n];
            mpMkgm(logn, gm, 0, (int)prime.g, p, p0i);
            // Process f polynomial
            for (int v = 0; v < n; v++)
            {
                tmp[tmpOff + t2Start + v] = zintModSmallSigned(tmp, tmpOff + fsStart + v, slen, n, p, p0i, R2, Rx);
            }

            mpNTT(logn, tmp, tmpOff + t2Start, gm, 0, p, p0i);
            for (int v = 0; v < hn; v++)
            {
                int prod = mpMontyMul(tmp[tmpOff + t2Start + 2 * v], tmp[tmpOff + t2Start + 2 * v + 1], p, p0i);
                tmp[tmpOff + fdOffset + v] = mpMontyMul(prod, R2, p, p0i);
            }

            // Process g polynomial
            for (int v = 0; v < n; v++)
            {
                tmp[tmpOff + t2Start + v] = zintModSmallSigned(tmp, tmpOff + gsStart + v, slen, n, p, p0i, R2, Rx);
            }
            mpNTT(logn, tmp, tmpOff + t2Start, gm, 0, p, p0i);
            for (int v = 0; v < hn; v++)
            {
                int prod = mpMontyMul(tmp[tmpOff + t2Start + 2 * v], tmp[tmpOff + t2Start + 2 * v + 1], p, p0i);
                tmp[tmpOff + gdOffset + v] = mpMontyMul(prod, R2, p, p0i);
            }
        }
    // Move results to front of buffer
    //System.arraycopy(tmp, tmpOff + fdStart, tmp, tmpOff, 2 * hn * tlen);
    var buffer: of
    }

    static public func mpMkigm(logn: Int64, igm: Array<Int64>, igmOff: Int64, ig: Int64, p: Int64, p0i: Int64) {
    let n: Int64 = 1 << logn
    // Precompute ig^(2^(10-logn))
    (10-logn))        for (int j = logn
    j < 10
    j++)        {
            ig = mpMontyMul(ig, ig, p, p0i);
        }
    int k = 10 - logn;        int x2 = mpHR(p);        int u = 0;        while (true)        {
            int v = REV10[u << k];
            igm[v + igmOff] = x2;
            //stdout.println(u + " " + v + " " + x2);
            u++;
            if (u >= n)
            {
                break;
            }
            x2 = mpMontyMul(x2, ig, p, p0i);
        }
    }

    static public func mpHR(p: Int64): Int64 {
    return (1 << 31) - p
    }

    static public func mpINTT(logn: Int64, a: Array<Int64>, offset: Int64, igm: Array<Int64>, igmOff: Int64, p: Int64, p0i: Int64) {
    //        if (logn == 0)
    //        {
    //            return;
    //        }
    let n: Int64 = 1 << logn
    let t: Int64 = 1
    for (lm in 0..logn) {
        let hm: Int64 = 1 << (logn - 1 - lm)
        let dt: Int64 = t << 1
        let v0: Int64 = 0
        for (u in 0..hm) {
            let s: Int64 = igm[igmOff + u + hm]
            for (v in 0..t) {
                let idx1: Int64 = offset + v0 + v
                let idx2: Int64 = idx1 + t
                let x1: Int64 = a[idx1]
                let x2: Int64 = a[idx2]
                a[idx1] = mpHalf(mpAdd(x1, x2, p), p)
                a[idx2] = mpMontyMul(mpSub(x1, x2, p), s, p, p0i)
            }
            v0 += dt
        }
        t = dt
    }
    }

    static public func mpRx31(e: Int64, p: Int64, p0i: Int64, R2: Int64): Int64 {
    // x <- 2^63 mod p = Montgomery representation of 2^31
    f 2^31 */        int x = mpHalf(R2, p)
    let d: Int64 = 1
    while (true)        {
            if ((e & 1) != 0)
            {
                d = mpMontyMul(d, x, p, p0i);
            }
            e >>>= 1;  // Use unsigned shift
            if (e == 0)
            {
                return d;
            }
            x = mpMontyMul(x, x, p, p0i) {
    }
    }

    static public func zintModSmallSigned(d: Array<Int64>, offset: Int64, len: Int64, stride: Int64, p: Int64, p0i: Int64, R2: Int64, Rx: Int64): Int64 {
    if (len == 0) {
        return 0
    }
    // First compute the unsigned modulus
    d modulus        int z = zintModSmallUnsigned(d, offset, len, stride, p, p0i, R2)
    // Check the sign bit (bit 30) of the most significant word
    cant word        int signBit = d[offset + (len - 1) * stride] >>> 30
    // Use unsigned shift
    let adjustment: Int64 = Rx & (-signBit)
    // Rx if sign bit set, 0 otherwise
    // Subtract adjustment to handle negative numbers
    e numbers        z = mpSub(z, adjustment, p)
    return z
    }

    static public func zintModSmallUnsigned(d: Array<Int64>, offset: Int64, len: Int64, stride: Int64, p: Int64, p0i: Int64, R2: Int64): Int64 {
    // * Algorithm: we inject words one by one, starting with the high
         * word. Each step is:
         *  - multiply x by 2^31
         *  - add new word
    // int x = 0;
    let z: Int64 = mpHalf(R2, p)
    // Start from the highest word (end of the array)
    he array)        int index = offset + len * stride;        for (int u = len
    u > 0
    u--)        {
            index -= stride;
            int w = d[index] - p;
            w += p & tbmask(w);
            x = mpMontyMul(x, z, p, p0i);
            x = mpAdd(x, w, p);
        }
    return x
    }

    static public func hawkRegenFg(logn: Int64, f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    match (logn)        {
        case 8:
            regenFg8(f, g, seed);
            break;
        case 9:
            regenFg9(f, g, seed);
            break;
        case 10:
            regenFg10(f, g, seed);
            break;
        default:
            throw new IllegalArgumentException("Unsupported logn value: " + logn) {
    }
    }

    static public func dec64le(buf: Array<Int8>): Int64 {
    let value: Int64 = 0
    for (i in 0..8) {
        value |= (long)(buf[i] & 0xFF) << (8 * i)
    }
    return value
    }

    static public func regenFg8(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 16
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        let jx: Int8 = j.toInt8()
        shake.update(jx)
        // In BouncyCastle, we don't need explicit flip - just extract
        just extract            for (int u = 0; u < 512; u += 64)            {
                byte[] qb = new byte[8];
                shake.doOutput(qb, 0, 8);
                long q = dec64le(qb);

                // Bit manipulation to convert to coefficients
                q = (q & 0x5555555555555555L) + ((q >>> 1) & 0x5555555555555555L);
                q = (q & 0x3333333333333333L) + ((q >>> 2) & 0x3333333333333333L);

                byte[] vv = new byte[16];
                for (int i = 0; i < 16; i++)
                {
                    int val = (int)(q & 0x0F) - 2;
                    vv[i] = (byte)val;
                    q >>>= 4;
                }

                if (u < 256)
                {
                    int destPos = u + (j << 4);
                    Array::copyOf(vv,  16);
                }
                else
                {
                    int destPos = (u - 256) + (j << 4);
                    Array::copyOf(vv,  16);
                }
            }
    }
    }

    static public func regenFg9(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 24
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        let jx: Int8 = j.toInt8()
        shake.update(jx)
        for (u in 0..1024) {
            let qb: Array<Int8> = Array<Int8>(8)
            shake.doOutput(qb, 0, 8)
            let q: Int64 = dec64le(qb)
            // Additional bit manipulation step
            manipulation step                q = (q & 0x5555555555555555L) + ((q >>> 1) & 0x5555555555555555L)
            q = (q & 0x3333333333333333L) + ((q >>> 2) & 0x3333333333333333L)
            q = (q & 0x0F0F0F0F0F0F0F0FL) + ((q >>> 4) & 0x0F0F0F0F0F0F0F0FL)
            let vv: Array<Int8> = Array<Int8>(8)
            for (i in 0..8) {
                let val: Int64 = (q & 0xFF) - 4.toInt64()
                vv[i] = (byte)val
                q >>>= 8
            }
            if (u < 512)                {
                    int destPos = u + (j << 3);
                    System.arraycopy(vv, 0, f, destPos, 8) {
            }
            else                {
                    int destPos = (u - 512) + (j << 3);
                    Array::copyOf(vv,  8);
                }
        }
    }
    }

    static public func regenFg10(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 40
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        let jx: Int8 = j.toInt8()
        shake.update(jx)
        for (u in 0..2048) {
            let qb: Array<Int8> = Array<Int8>(8)
            shake.doOutput(qb, 0, 8)
            let q: Int64 = dec64le(qb)
            // Additional bit manipulation steps
            anipulation steps                q = (q & 0x5555555555555555L) + ((q >>> 1) & 0x5555555555555555L)
            q = (q & 0x3333333333333333L) + ((q >>> 2) & 0x3333333333333333L)
            q = (q & 0x0F0F0F0F0F0F0F0FL) + ((q >>> 4) & 0x0F0F0F0F0F0F0F0FL)
            q = (q & 0x00FF00FF00FF00FFL) + ((q >>> 8) & 0x00FF00FF00FF00FFL)
            let vv: Array<Int8> = Array<Int8>(4)
            for (i in 0..4) {
                let val: Int64 = (q & 0xFFFF) - 8.toInt64()
                vv[i] = (byte)val
                q >>>= 16
            }
            if (u < 1024)                {
                    int destPos = u + (j << 2);
                    System.arraycopy(vv, 0, f, destPos, 4) {
            }
            else                {
                    int destPos = (u - 1024) + (j << 2);
                    Array::copyOf(vv,  4);
                }
        }
    }
    }

    static public func polySqNorm(logn: Int64, f: Array<Int8>, fOff: Int64): Int64 {
    let n: Int64 = 1 << logn
    let s: Int64 = 0
    for (u in 0..n) {
        let x: Int64 = f[u + fOff]
        s += x * x
    }
    return s
    }

    static public func vectFFT(logn: Int64, f: Array<Int64>, fOff: Int64) {
    let hn: Int64 = 1 << (logn - 1)
    let t: Int64 = hn
    for (lm in 0..logn) {
        let m: Int64 = 1 << lm
        let ht: Int64 = t >>> 1
        let j0: Int64 = 0
        let hm: Int64 = m >>> 1
        for (i in 0..hm) {
            // Get twiddle factor from precomputed table
            let s: Fxc = Utils.GM_TAB[m + i]
            let sRe: Int64 = s.re
            let sIm: Int64 = s.im
            for (j in 0..j0 + ht) {
                // Extract complex numbers
                let xRe: Int64 = f[fOff + j]
                let xIm: Int64 = f[fOff + j + hn]
                let yRe: Int64 = f[fOff + j + ht]
                let yIm: Int64 = f[fOff + j + ht + hn]
                // y * s (complex multiplication) using Karatsuba-like trick from fxcMul
                ike trick from fxcMul                    long z0 = fxrMulInline(sRe, yRe)
                let z1: Int64 = fxrMulInline(sIm, yIm)
                let z2: Int64 = fxrMulInline(sRe + sIm, yRe + yIm)
                let yMulRe: Int64 = z0 - z1
                let yMulIm: Int64 = z2 - (z0 + z1)
                // Butterfly: (x + y*s, x - y*s)
                y: (x + y*s, x - y*s)                    f[fOff + j]           = xRe + yMulRe
                f[fOff + j + hn]      = xIm + yMulIm
                f[fOff + j + ht]      = xRe - yMulRe
                f[fOff + j + ht + hn] = xIm - yMulIm
            }
            j0 += t
        }
        t = ht
    }
    }

    static public func fxrMulInline(x: Int64, y: Int64): Int64 {
    let xh: Int64 = (x >> 32).toInt64()
    let yh: Int64 = (y >> 32).toInt64()
    let xl: Int64 = x & 0xFFFFFFFFL
    let yl: Int64 = y & 0xFFFFFFFFL
    let z0: Int64 = (xl * yl) >>> 32
    let z1: Int64 = xl * yh
    let z2: Int64 = yl * xh
    let z3: Int64 = ((long)xh * yh) << 32
    return z0 + z1 + z2 + z3
    }

    static public func vectIFFT(logn: Int64, f: Array<Int64>, fOff: Int64) {
    let hn: Int64 = 1 << (logn - 1)
    let ht: Int64 = 1
    var lm = logn - 1
    while (lm > 0) {
        let m: Int64 = 1 << lm
        let t: Int64 = ht << 1
        let j0: Int64 = 0
        let hm: Int64 = m >>> 1
        for (i in 0..hm) {
            let gm: Fxc = Utils.GM_TAB[m + i]
            let sRe: Int64 = gm.re
            let sIm: Int64 = -gm.im
            // conjugate
            for (j in 0..j0 + ht) {
                let xRe: Int64 = f[j + fOff]
                let xIm: Int64 = f[j + fOff + hn]
                let yRe: Int64 = f[j + fOff + ht]
                let yIm: Int64 = f[j + fOff + ht + hn]
                // z1 = (x + y) / 2 (matches fxrDiv2e(.,1): (v+1)>>1)
                // z2 = s * ((x - y) / 2)
                Div2e(.,1): (v+1)>>1)                    long z1Re = (xRe + yRe + 1) >> 1;                    long z1Im = (xIm + yIm + 1) >> 1;                    f[j + fOff]      = z1Re;                    f[j + fOff + hn] = z1Im;2 = s * ((x - y) / 2)                    long dRe = (xRe - yRe + 1) >> 1;                    long dIm = (xIm - yIm + 1) >> 1;                    long w0 = fxrMulInline(sRe, dRe);                    long w1 = fxrMulInline(sIm, dIm);                    long w2 = fxrMulInline(sRe + sIm, dRe + dIm);                    f[j + fOff + ht]      = w0 - w1;                    f[j + fOff + ht + hn] = w2 - (w0 + w1)
            }
            j0 += t
        }
        ht = t
        lm--
    }
    }

    static public func make_fg_intermediate(prof: HawkParameters, logn_top: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, depth: Int64, tmp: Array<Int64>, tmpOff: Int64) {
    makeFgZero(logn_top, f, fOff, g, gOff, tmp, tmpOff)
    for (d in 0..depth) {
        makeFgStep(prof, logn_top, d, tmp, tmpOff)
    }
    }

    static public func make_fg_deepest(prof: HawkParameters, logn_top: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, tmp: Array<Int64>, tmpOff: Int64, sav_off: Int64): Int64 {
    makeFgZero(logn_top, f, fOff, g, gOff, tmp, tmpOff)
    let r: Int64 = 1
    let n: Int64 = 1 << logn_top
    let b: Int64 = 0
    for (u in 0..n) {
        b |= tmp[tmpOff + u] - 1
    }
    r = 1 - (b >>> 31)
    for (d in 0..logn_top) {
        makeFgStep(prof, logn_top, d, tmp, tmpOff)
        let d2: Int64 = d + 1
        if (d2 < logn_top && d2 >= prof.minSaveFg[logn_top])            {
                int slen = prof.maxBlSmall[d2];
                int fglen = slen << (logn_top + 1 - d2);
                sav_off -= fglen;
                System.arraycopy(tmp, tmpOff, tmp, sav_off, fglen) {
        }
    }
    return r
    }

    static public func zint_bezout(tmp: Array<Int64>, u: Int64, v: Int64, x: Int64, y: Int64, len: Int64, tmpOff: Int64): Int64 {
    if (len == 0) {
        return 0
    }
    // * Algorithm is basically the optimized binary GCD as described in:
         *    https://eprint.iacr.org/2020/972
         * The paper shows that with registers of size 2*k bits, one can
         * do k-1 inner iterations and get a reduction by k-1 bits. In
         * fact, it also works with registers of 2*k-1 bits (though not
         * 2*k-2; the "upper half" of the approximation must have at
         * least one extra bit). Here, we want to perform 31 inner
         * iterations (since that maps well to Montgomery reduction with
         * our 31-bit words) so we must use 63-bit approximations.
         *
         * We also slightly expand the original algorithm by maintaining
         * four coefficients (u0, u1, v0 and v1) instead of the two
         * coefficients (u, v), because we want a full Bezout relation,
         * not just a modular inverse.
         *
         * We set up integers u0, v0, u1, v1, a and b. Throughout the
         * algorithm, they maintain the following invariants:
         *   a = x*u0 - y*v0
         *   b = x*u1 - y*v1
         *   0 <= a <= x
         *   0 <= b <= y
         *   0 <= u0 < y
         *   0 <= v0 < x
         *   0 <= u1 <= y
         *   0 <= v1 < x
    // int u0 = tmpOff;
    let v0: Int64 = u0 + len
    let u1: Int64 = u
    let v1: Int64 = v
    let a: Int64 = v0 + len
    let b: Int64 = a + len
    // * We'll need the Montgomery reduction coefficients.
    // int x0i = mp_ninv31(tmp[x]);
    let y0i: Int64 = mp_ninv31(tmp[y])
    // * Initial values:
         *   a = x   u0 = 1   v0 = 0
         *   b = y   u1 = y   v1 = x - 1
         * Note that x is odd, so computing x-1 is easy.
    // System.arraycopy(tmp, x, tmp, a, len);
    Array::copyOf(tmp,  len)
    tmp[u0] = 1
    tmp.fill(u0 + 1, u0 + len, 0)
    tmp.fill(v0, v0 + len, 0)
    Array::copyOf(tmp,  len)
    Array::copyOf(tmp,  len)
    tmp[v1]--
    // * Each input operand may be as large as 31*len bits, and we
         * reduce the total length by at least 31 bits at each iteration.
    // for (int num = 62 * len + 31; num >= 30; num -= 31)        {
            /*
             * Extract the top 32 bits of a and b: if j is such that:
             *   2^(j-1) <= max(a,b) < 2^j
             * then we want:
             *   xa = (2^31)*floor(a / 2^(j-32)) + (a mod 2^31)
             *   xb = (2^31)*floor(a / 2^(j-32)) + (b mod 2^31)
             * (if j < 63 then xa = a and xb = b).
             */
            int c0 = 0xFFFFFFFF;
            int c1 = 0xFFFFFFFF;
            int cp = 0xFFFFFFFF;
            int a0 = 0;
            int a1 = 0;
            int b0 = 0;
            int b1 = 0;
            int j = len;
            while (j-- > 0)
            {
                int aw = tmp[a + j];
                int bw = tmp[b + j];
                a1 ^= c1 & (a1 ^ aw);
                a0 ^= c0 & (a0 ^ aw);
                b1 ^= c1 & (b1 ^ bw);
                b0 ^= c0 & (b0 ^ bw);
                cp = c0;
                c0 = c1;
                int cond = ((aw | bw) + 0x7FFFFFFF) >>> 31;
                c1 &= cond - 1;
            }

            /*
             * Possible situations:
             *   cp = 0, c0 = 0, c1 = 0
             *     j >= 63, top words of a and b are in a0:a1 and b0:b1
             *     (a1 and b1 are highest, a1|b1 != 0)
             *
             *   cp = -1, c0 = 0, c1 = 0
             *     32 <= j <= 62, a0:a1 and b0:b1 contain a and b, exactly
             *
             *   cp = -1, c0 = -1, c1 = 0
             *     j <= 31, a0 and a1 both contain a, b0 and b1 contain b
             *
             * When j >= 63, we align the top words to ensure that we get
             * the full 32 bits. We also take care to always call
             * lzcnt() with a non-zero operand.
             */
            int s = lzcnt_nonzero(a1 | b1 | ((cp & c0) >>> 1));
            int ha = (a1 << s) | (a0 >>> (31 - s));
            int hb = (b1 << s) | (b0 >>> (31 - s));

            /*
             * If j <= 62, then we instead use the non-aligned bits.
             */
            ha ^= (cp & (ha ^ a1));
            hb ^= (cp & (hb ^ b1));

            /*
             * If j <= 31, then all of the above was bad, and we simply
             * clear the upper bits.
             */
            ha &= ~c0;
            hb &= ~c0;

            /*
             * Assemble the approximate values xa and xb (63 bits each).
             */
            long xa = ((ha & 0xFFFFFFFFL) << 31) | (tmp[a] & 0x7FFFFFFFL);
            long xb = ((hb & 0xFFFFFFFFL) << 31) | (tmp[b] & 0x7FFFFFFFL);

            /*
             * Compute reduction factors:
             *   a' = a*pa + b*pb
             *   b' = a*qa + b*qb
             * such that a' and b' are both multiples of 2^31, but are
             * only marginally larger than a and b.
             * Each coefficient is in the -(2^31-1)..+2^31 range. To keep
             * them on 32-bit values, we compute pa+(2^31-1)... and so on.
             */
            long fg0 = 1;
            long fg1 = 1L << 32;
            for (int i = 0; i < 31; i++)
            {
                long a_odd = -(xa & 1);
                long dx = xa - xb;
                dx = dx >> 63;
                long swap = a_odd & dx;
                long t1 = swap & (xa ^ xb);
                xa ^= t1;
                xb ^= t1;
                long t2 = swap & (fg0 ^ fg1);
                fg0 ^= t2;
                fg1 ^= t2;
                xa -= a_odd & xb;
                fg0 -= a_odd & fg1;
                xa >>= 1;
                fg1 <<= 1;
            }

            fg0 += 0x7FFFFFFF7FFFFFFFL;
            fg1 += 0x7FFFFFFF7FFFFFFFL;
            long f0 = (fg0 & 0xFFFFFFFFL) - 0x7FFFFFFFL;
            long g0 = (fg0 >>> 32) - 0x7FFFFFFFL;
            long f1 = (fg1 & 0xFFFFFFFFL) - 0x7FFFFFFFL;
            long g1 = (fg1 >>> 32) - 0x7FFFFFFFL;

            /*
             * Apply the update factors.
             */
            int negab = zint_co_reduce(tmp, a, b, len, f0, g0, f1, g1);
            f0 -= (f0 + f0) & -(negab & 1);
            g0 -= (g0 + g0) & -(negab & 1);
            f1 -= (f1 + f1) & -((negab >>> 1) & 1);
            g1 -= (g1 + g1) & -((negab >>> 1) & 1);
            zint_co_reduce_mod(tmp, u0, u1, y, len, y0i, f0, g0, f1, g1);
            zint_co_reduce_mod(tmp, v0, v1, x, len, x0i, f0, g0, f1, g1);
        }
    // * b contains GCD(x,y), provided that x and y were indeed odd.
         * Result is correct if the GCD is 1.
    // int r = tmp[b] ^ 1;
    for (j in 0..len) {
        r |= tmp[b + j]
    }
    r |= (tmp[x] & tmp[y] & 1) ^ 1
    return 1 - (r >>> 31)
    }

    static public func mp_ninv31(x: Int64): Int64 {
    let y: Int64 = 2 - x
    y *= 2 - x * y
    y *= 2 - x * y
    y *= 2 - x * y
    y *= 2 - x * y
    return -y & 0x7FFFFFFF
    }

    static public func lzcnt_nonzero(x: Int64): Int64 {
    return Integers.numberOfLeadingZeros(x)
    }

    static public func zint_co_reduce(tmp: Array<Int64>, a: Int64, b: Int64, len: Int64, xa: Int64, xb: Int64, ya: Int64, yb: Int64): Int64 {
    let cca: Int64 = 0
    let ccb: Int64 = 0
    for (u in 0..len) {
        let wa: Int64 = tmp[a + u]
        let wb: Int64 = tmp[b + u]
        let za: Int64 = wa * xa + wb * xb + cca
        let zb: Int64 = wa * ya + wb * yb + ccb
        if (u > 0)            {
                tmp[a + u - 1] = (int)za & 0x7FFFFFFF;
                tmp[b + u - 1] = (int) {
            zb & 0x7FFFFFFF
        }
        cca = za >> 31
        ccb = zb >> 31
    }
    tmp[a + len - 1] = (int)cca & 0x7FFFFFFF
    tmp[b + len - 1] = (int)ccb & 0x7FFFFFFF
    let nega: Int64 = (cca >>> 63).toInt64()
    let negb: Int64 = (ccb >>> 63).toInt64()
    zint_negate(tmp, a, len, nega)
    zint_negate(tmp, b, len, negb)
    return nega | (negb << 1)
    }

    static public func zint_co_reduce_mod(tmp: Array<Int64>, a: Int64, b: Int64, m: Int64, len: Int64, m0i: Int64, xa: Int64, xb: Int64, ya: Int64, yb: Int64) {
    let cca: Int64 = 0
    let ccb: Int64 = 0
    let fa: Int64 = ((tmp[a] * xa + tmp[b] * xb) * m0i) & 0x7FFFFFFF.toInt64()
    let fb: Int64 = ((tmp[a] * ya + tmp[b] * yb) * m0i) & 0x7FFFFFFF.toInt64()
    for (u in 0..len) {
        let wa: Int64 = tmp[a + u]
        let wb: Int64 = tmp[b + u]
        let mw: Int64 = tmp[m + u]
        let za: Int64 = wa * xa + wb * xb + mw * (long)fa + cca
        let zb: Int64 = wa * ya + wb * yb + mw * (long)fb + ccb
        if (u > 0)            {
                tmp[a + u - 1] = (int)za & 0x7FFFFFFF;
                tmp[b + u - 1] = (int) {
            zb & 0x7FFFFFFF
        }
        cca = za >> 31
        ccb = zb >> 31
    }
    tmp[a + len - 1] = (int)cca
    tmp[b + len - 1] = (int)ccb
    zint_finish_mod(tmp, a, m, len, (int)(cca >>> 63))
    zint_finish_mod(tmp, b, m, len, (int)(ccb >>> 63))
    }

    static public func zint_finish_mod(tmp: Array<Int64>, a: Int64, m: Int64, len: Int64, neg: Int64) {
    let cc: Int64 = 0
    for (u in 0..len) {
        cc = (tmp[a + u] - tmp[m + u] - cc) >>> 31
    }
    let xm: Int64 = -neg >>> 1
    let ym: Int64 = -(neg | (1 - cc))
    cc = neg
    for (u in 0..len) {
        let mw: Int64 = (tmp[m + u] ^ xm) & ym
        let aw: Int64 = tmp[a + u] - mw - cc
        tmp[a + u] = aw & 0x7FFFFFFF
        cc = aw >>> 31
    }
    }

    static public func zint_negate(a: Array<Int64>, aOff: Int64, len: Int64, ctl: Int64) {
    let cc: Int64 = ctl
    let m: Int64 = (-ctl) >>> 1
    // This generates 0x7FFFFFFF if ctl=1, 0 otherwise
    for (u in 0..len) {
        let aw: Int64 = a[aOff + u]
        aw = (aw ^ m) + cc
        a[aOff + u] = aw & 0x7FFFFFFF
        cc = aw >>> 31
        // Unsigned shift to get carry
    }
    }

    static public func solve_NTRU_deepest(prof: HawkParameters, logn_top: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, tmp: Array<Int64>, tmpOff: Int64): Int64 {
    // Call make_fg_deepest and check return value
    rn value        int sav_off = 6 << logn_top
    // * Get (f,g) at the deepest level (i.e. Res(f,X^n+1) and Res(g,X^n+1)).
         * Obtained (f,g) are in RNS+NTT (since degree n = 1, this is
         * equivalent to RNS).
    // int r = make_fg_deepest(prof, logn_top, f, fOff, g, gOff, tmp, tmpOff, sav_off + tmpOff);
    if (r == 0) {
        return SOLVE_ERR_GCD
    }
    let len: Int64 = prof.maxBlSmall[logn_top]
    // * Reorganize memory:
         *    Fp   output F (len)
         *    Gp   output G (len)
         *    fp   Res(f,X^n+1) (len)
         *    gp   Res(g,X^n+1) (len)
         *    t1   rest of temporary
    // int Fp = tmpOff;
    let Gp: Int64 = Fp + len
    let fp: Int64 = Gp + len
    let gp: Int64 = fp + len
    let t1: Int64 = gp + len
    Array::copyOf(tmp,  2 * len)
    // Rebuild CRT for the resultants
    esultants        zintRebuildCRT(tmp, fp, len, 1, 2, 0, tmp, t1, PRIMES)
    // Compute Bezout coefficients
    fficients        if (zint_bezout(tmp, Gp, Fp, fp, gp, len, t1) == 0)        {
            return SOLVE_ERR_GCD;
        }
    // Multiply by q if needed
    if needed        if (prof.q != 1)        {
            if (zint_mul_small(tmp, Fp, len, prof.q) != 0 ||
                zint_mul_small(tmp, Gp, len, prof.q) != 0)
            {
                return SOLVE_ERR_REDUCE;
            }
        }
    return SOLVE_OK
    }

    static public func zint_mul_small(a: Array<Int64>, aOff: Int64, len: Int64, x: Int64): Int64 {
    let cc: Int64 = 0
    for (u in 0..len) {
        let z: Int64 = a[aOff + u] * (long)x + cc.toInt64()
        a[aOff + u] = (int)z & 0x7FFFFFFF
        cc = z >>> 31
    }
    return cc.toInt64()
    }

    static public func solve_NTRU_intermediate(prof: HawkParameters, logn_top: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, depth: Int64, tmp: Array<Int64>, tmpOff: Int64): Int64 {
    // * MAX SIZE:
         *    input: 2 * hn * max_bl_small[depth + 1]
    // int logn = logn_top - depth;
    let n: Int64 = 1 << logn
    let hn: Int64 = n >>> 1
    // * slen   size for (f,g) at this level (also output (F,G))
         * llen   size for unreduced (F,G) at this level
         * dlen   size for input (F,G) from deeper level
         * Note: we always have llen >= dlen (constraint enforced in profiles)
    // int slen = prof.maxBlSmall[depth];
    let llen: Int64 = prof.maxBlLarge[depth]
    let dlen: Int64 = prof.maxBlSmall[depth + 1]
    // * Fd   F from deeper level (dlen*hn)
         * Gd   G from deeper level (dlen*hn)
         * ft   f from this level (slen*n)
         * gt   g from this level (slen*n)
    // int Fd = tmpOff;
    let Gd: Int64 = Fd + dlen * hn
    let fgt: Int64 = Gd + dlen * hn
    // Get (f,g) for this level (in RNS+NTT).
    RNS+NTT).        if (depth < prof.minSaveFg[logn_top])        {
            make_fg_intermediate(prof, logn_top, f, fOff, g, gOff, depth, tmp, tmpOff + fgt);
        }
    else        {
            int sav_fg = tmpOff + (6 << logn_top);
            for (int d = prof.minSaveFg[logn_top]; d <= depth; d++)
            {
                sav_fg -= prof.maxBlSmall[d] << (logn_top + 1 - d);
            }
            Array::copyOf(tmp,  2 * slen * n);
        }
    // obsolete
        kg_stats_set_max_size(logn_top, depth,
            2 * dlen * hn + 3 * ((size_t)1 << logn_top));
    // * Move buffers so that we have room for the unreduced (F,G) at
         * this level.
         *   Ft   F from this level (unreduced) (llen*n)
         *   Gt   G from this level (unreduced) (llen*n)
         *   ft   f from this level (slen*n)
         *   gt   g from this level (slen*n)
         *   Fd   F from deeper level (dlen*hn)
         *   Gd   G from deeper level (dlen*hn)
    // Move data to new positions
    // obsolete
        kg_stats_set_max_size(logn_top, depth,
            2 * llen * n + 2 * slen * n + 2 * dlen * hn);
    // * Convert Fd and Gd to RNS, with output temporarily stored
         * in (Ft, Gt). Fd and Gd have degree hn only; we store the
         * values for each modulus p in the _last_ hn slots of the
         * n-word line for that modulus.
    // */        int Ft = tmpOff;        int Gt = Ft + llen * n;        int ft = Gt + llen * n;        int gt = ft + slen * n;        Fd = gt + slen * n;        Gd = Fd + dlen * hn;        int t1 = Gd + dlen * hn;positions        System.arraycopy(tmp, tmpOff + fgt, tmp, tmpOff + ft, 2 * n * slen);        System.arraycopy(tmp, tmpOff, tmp, tmpOff + Fd, 2 * hn * dlen);        */        */        for (int u = 0;
    u < llen
    u++)        {
            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;
            int Rx = mpRx31(dlen, p, p0i, R2);

            int xt = Ft + u * n + hn;
            int yt = Gt + u * n + hn;

            for (int v = 0; v < hn; v++)
            {
                tmp[tmpOff + xt + v] = zintModSmallSigned(tmp, Fd + v, dlen, hn, p, p0i, R2, Rx);
                tmp[tmpOff + yt + v] = zintModSmallSigned(tmp, Gd + v, dlen, hn, p, p0i, R2, Rx);
            }
        }
    // * Fd and Gd are no longer needed.
    // * Compute (F,G) (unreduced) modulo sufficiently many small primes.
         * We also un-NTT (f,g) as we go; when slen primes have been
         * processed, we obtain (f,g) in RNS, and we apply the CRT to
         * get (f,g) in plain representation.
    // t1 = Fd;        */        for (int u = 0;
    u < llen
    u++)        {
            /*
             * If we have processed exactly slen primes, then (f,g)
             * are in RNS, and we can rebuild them.
             */
            if (u == slen)
            {
                zintRebuildCRT(tmp, ft, slen, n, 2, 1, tmp, t1, PRIMES);
            }

            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;
            /*
             * Memory layout: we keep Ft, Gt, ft and gt; we append:
             *   gm    NTT support (n)
             *   igm   iNTT support (n)
             *   fx    temporary f mod p (NTT) (n)
             *   gx    temporary g mod p (NTT) (n)
             */
            int gm = t1;
            int igm = gm + n;
            int fx = igm + n;
            int gx = fx + n;


            mpMkgmigm(logn, tmp, tmpOff + gm, tmp, tmpOff + igm, (int)prime.g, (int)prime.ig, p, p0i);

            if (u < slen)
            {
                Array::copyOf(tmp,  n);
                Array::copyOf(tmp,  n);
                mpINTT(logn, tmp, tmpOff + ft + u * n, tmp, tmpOff + igm, p, p0i);
                mpINTT(logn, tmp, tmpOff + gt + u * n, tmp, tmpOff + igm, p, p0i);
            }
            else
            {
                int Rx = mpRx31(slen, p, p0i, R2);
                for (int v = 0; v < n; v++)
                {
                    tmp[tmpOff + fx + v] = zintModSmallSigned(tmp, tmpOff + ft + v, slen, n, p, p0i, R2, Rx);
                    tmp[tmpOff + gx + v] = zintModSmallSigned(tmp, tmpOff + gt + v, slen, n, p, p0i, R2, Rx);
                }
                mpNTT(logn, tmp, tmpOff + fx, tmp, tmpOff + gm, p, p0i);
                mpNTT(logn, tmp, tmpOff + gx, tmp, tmpOff + gm, p, p0i);
            }

            /*
             * We have (F,G) from deeper level in Ft and Gt, in
             * RNS. We apply the NTT modulo p.
             */
            int Fe = Ft + u * n;
            int Ge = Gt + u * n;
            mpNTT(logn - 1, tmp, tmpOff + Fe + hn, tmp, tmpOff + gm, p, p0i);
            mpNTT(logn - 1, tmp, tmpOff + Ge + hn, tmp, tmpOff + gm, p, p0i);

            /*
             * Compute F and G (unreduced) modulo p.
             */
            for (int v = 0; v < hn; v++)
            {
                int fa = tmp[tmpOff + fx + (v << 1)];
                int fb = tmp[tmpOff + fx + (v << 1) + 1];
                int ga = tmp[tmpOff + gx + (v << 1)];
                int gb = tmp[tmpOff + gx + (v << 1) + 1];
                int mFp = mpMontyMul(tmp[tmpOff + Fe + v + hn], R2, p, p0i);
                int mGp = mpMontyMul(tmp[tmpOff + Ge + v + hn], R2, p, p0i);
                tmp[tmpOff + Fe + (v << 1)] = mpMontyMul(gb, mFp, p, p0i);
                tmp[tmpOff + Fe + (v << 1) + 1] = mpMontyMul(ga, mFp, p, p0i);
                tmp[tmpOff + Ge + (v << 1)] = mpMontyMul(fb, mGp, p, p0i);
                tmp[tmpOff + Ge + (v << 1) + 1] = mpMontyMul(fa, mGp, p, p0i);
            }

            /*
             * We want the new (F,G) in RNS only (no NTT).
             */
            mpINTT(logn, tmp, tmpOff + Fe, tmp, tmpOff + igm, p, p0i);
            mpINTT(logn, tmp, tmpOff + Ge, tmp, tmpOff + igm, p, p0i);
        }
    // * Edge case: if slen == llen, then we have not rebuilt (f,g)
         * into plain representation yet, so we do it now.
    // if (slen == llen)        {
            zintRebuildCRT(tmp, ft, slen, n, 2, 1, tmp, t1, PRIMES);
        }
    // * We now have the unreduced (F,G) in RNS. We rebuild their
         * plain representation.
    // * We now reduce these (F,G) with Babai's nearest plane
         * algorithm. The reduction conceptually goes as follows:
         *   k <- round((F*adj(f) + G*adj(g))/(f*adj(f) + g*adj(g)))
         *   (F, G) <- (F - k*f, G - k*g)
         * We use fixed-point approximations of (f,g) and (F, G) to get
         * a value k as a small polynomial with scaling; we then apply
         * k on the full-width polynomial. Each iteration "shaves" a
         * a few bits off F and G.
         *
         * We apply the process sufficiently many times to reduce (F, G)
         * to the size of (f, g) with a reasonable probability of success.
         * Since we want full constant-time processing, the number of
         * iterations and the accessed slots work on some assumptions on
         * the sizes of values (sizes have been measured over many samples,
         * and a margin of 5 times the standard deviation).
    // * If depth is at least 2, and we will use the NTT to subtract
         * k*(f,g) from (F,G), then we will need to convert (f,g) to NTT over
         * slen+1 words, which requires an extra word to ft and gt.
    // zintRebuildCRT(tmp, Ft, llen, n, 2, 1, tmp, t1, PRIMES);        */        */        boolean use_sub_ntt = (depth > 1 && logn >= MIN_LOGN_FGNTT);        if (use_sub_ntt)        {
            System.arraycopy(tmp, tmpOff + gt, tmp, tmpOff + gt + n, n * slen);
            gt += n;
            t1 += 2 * n;
        }
    // * New layout:
         *   Ft    F from this level (unreduced) (llen*n)
         *   Gt    G from this level (unreduced) (llen*n)
         *   ft    f from this level (slen*n) (+n if use_sub_ntt)
         *   gt    g from this level (slen*n) (+n if use_sub_ntt)
         *   rt3   (n fxr = 2*n)
         *   rt4   (n fxr = 2*n)
         *   rt1   (hn fxr = n)
    // * Convert f and g into fixed-point approximations, in rt3 and rt4,
         * respectively. They are scaled down by 2^(scale_fg + scale_x).
         * scale_fg is public (it depends only on the recursion depth), but
         * scale_x comes from a measurement on the actual values of (f,g) and
         * is thus secret.
         *
         * The value scale_x is adjusted so that the largest coefficient is
         * close to, but lower than, some limit t (in absolute value). The
         * limit t is chosen so that f*adj(f) + g*adj(g) does not overflow,
         * i.e. all coefficients must remain below 2^31.
         *
         * Let n be the degree; we know that n <= 2^10. The squared norm
         * of a polynomial is the sum of the squared norms of the
         * coefficients, with the squared norm of a complex number being
         * the product of that number with its complex conjugate. If all
         * coefficients of f are less than t (in absolute value), then
         * the squared norm of f is less than n*t^2. The squared norm of
         * FFT(f) (f in FFT representation) is exactly n times the
         * squared norm of f, so this leads to n^2*t^2 as a maximum
         * bound. adj(f) has the same norm as f. This implies that each
         * complex coefficient of FFT(f) has a maximum squared norm of
         * n^2*t^2 (with a maximally imbalanced polynomial with all
         * coefficient but one being zero). The computation of f*adj(f)
         * exactly is, in FFT representation, the product of each
         * coefficient with its conjugate; thus, the coefficients of
         * f*adj(f), in FFT representation, are at most n^2*t^2.
         *
         * Since we want the coefficients of f*adj(f)+g*adj(g) not to exceed
         * 2^31, we need n^2*t^2 <= 2^30, i.e. n*t <= 2^15. We can adjust t
         * accordingly (called scale_t in the code below). We also need to
         * take care that t must not exceed scale_x. Approximation of f and
         * g are extracted with scale scale_fg + scale_x - scale_t, and
         * later fixed by dividing them by 2^scale_t.
    // * rt is the 64-bit fixed-point view that the reference C aliases over
         * tmp (fxr *rt = (fxr *)tmp). We keep it as a persistent scratch array:
         * poly_big_to_fixed() writes it directly from the int[] data and the
         * fxr_round() loop reads it back into int[] tmp[k_offset], so the two
         * domains never need a bulk re-sync (the FFT scratch region and the
         * int F/G/f/g region are disjoint in the buffer layout).
    // * Compute adj(f)/(f*adj(f) + g*adj(g)) into rt3 (FFT).
         * Compute adj(g)/(f*adj(f) + g*adj(g)) into rt4 (FFT).
    // int rt3 = t1 / 2;        int rt4 = rt3 + n;        int rt1 = rt4 + n;        int rlen = Math.min(prof.wordWin[depth], slen);        int blen = slen - rlen;        int ftb = ft + blen * n;        int gtb = gt + blen * n;        int scale_fg = 31 * blen;        int scale_FG = 31 * llen;        */        int scale_xf = poly_max_bitlength(logn, tmp, tmpOff + ftb, rlen);        int scale_xg = poly_max_bitlength(logn, tmp, tmpOff + gtb, rlen);        int scale_x = scale_xf;        scale_x ^= (scale_xf ^ scale_xg) & tbmask(scale_xf - scale_xg);        int scale_t = 15 - logn;        scale_t ^= (scale_t ^ scale_x) & tbmask(scale_x - scale_t);        int scdiff = scale_x - scale_t;        */        long[] rt = new long[(tmp.length - tmpOff) >>> 1];        poly_big_to_fixed(logn, rt, rt3, tmp, tmpOff + ftb, rlen, scdiff);        poly_big_to_fixed(logn, rt, rt4, tmp, tmpOff + gtb, rlen, scdiff);        */        vectFFT(logn, rt, rt3);        vectFFT(logn, rt, rt4);        vect_norm_fft(logn, rt, rt1, rt, rt3, rt, rt4);        vect_mul2e(logn, rt, rt3, scale_t);        vect_mul2e(logn, rt, rt4, scale_t);        for (int u = 0;
    u < hn
    u++)        {
            rt[rt3 + u] = fxr_div(rt[rt3 + u], rt[rt1 + u]);
            rt[rt3 + u + hn] = fxr_div(fxr_neg(rt[rt3 + u + hn]), rt[rt1 + u]);
            rt[rt4 + u] = fxr_div(rt[rt4 + u], rt[rt1 + u]);
            rt[rt4 + u + hn] = fxr_div(fxr_neg(rt[rt4 + u + hn]), rt[rt1 + u]);
        }
    // * New layout:
         *   Ft    F from this level (unreduced) (llen*n)
         *   Gt    G from this level (unreduced) (llen*n)
         *   ft    f from this level (slen*n) (+n if use_sub_ntt)
         *   gt    g from this level (slen*n) (+n if use_sub_ntt)
         *   rt3   (n fxr = 2*n)
         *   rt4   (n fxr = 2*n)
         *   rt1   (n fxr = 2*n)     |   k    (n)
         *   rt2   (n fxr = 2*n)     |   t2   (3*n)
         * Exception: at depth == 1, we omit ft and gt:
         *   Ft    F from this level (unreduced) (llen*n)
         *   Gt    G from this level (unreduced) (llen*n)
         *   rt3   (n fxr = 2*n)
         *   rt4   (n fxr = 2*n)
         *   rt1   (n fxr = 2*n)     |   k    (n)
         *   rt2   (n fxr = 2*n)     |   t2   (3*n)
    // if (depth == 1)        {
            t1 = ft;
            int nrt3 = t1 / 2;
            System.arraycopy(rt, rt3, rt, nrt3, 2 * n);
            rt3 = nrt3;
            rt4 = rt3 + n;
            rt1 = rt4 + n;
        }
    // Prepare k array
    y        int k_offset = rt1 * 2;        int t2 = k_offset + n;        int rt2 = t2 / 2;        if (rt2 < rt1 + n)        {
            rt2 = rt1 + n;
        }
    // * If we are going to use poly_sub_scaled_ntt(), then we convert
         * f and g to the NTT representation. Since poly_sub_scaled_ntt()
         * itself will use more than n*(slen+2) words in t2[], we can do
         * the same here.
    // if (use_sub_ntt)        {
            int gm_offset = t2;
            int tn_offset = gm_offset + n;

            for (int u = 0; u <= slen; u++)
            {
                SmallPrime prime = PRIMES[u];
                int p = (int)prime.p;
                int p0i = (int)prime.p0i;
                int R2 = (int)prime.R2;
                int Rx = mpRx31(slen, p, p0i, R2);

                mpMkgm(logn, tmp, tmpOff + gm_offset, (int)prime.g, p, p0i);

                for (int v = 0; v < n; v++)
                {
                    tmp[tn_offset + v] = zintModSmallSigned(tmp, ft + v, slen, n, p, p0i, R2, Rx);
                }
                mpNTT(logn, tmp, tmpOff + tn_offset, tmp, tmpOff + gm_offset, p, p0i);
                tn_offset += n;
            }

            System.arraycopy(tmp, tmpOff + gm_offset + n, tmp, tmpOff + ft, (slen + 1) * n);
            tn_offset = gm_offset + n;

            for (int u = 0; u <= slen; u++)
            {
                SmallPrime prime = PRIMES[u];
                int p = (int)prime.p;
                int p0i = (int)prime.p0i;
                int R2 = (int)prime.R2;
                int Rx = mpRx31(slen, p, p0i, R2);

                mpMkgm(logn, tmp, tmpOff + gm_offset, (int)prime.g, p, p0i);

                for (int v = 0; v < n; v++)
                {
                    tmp[tmpOff + tn_offset + v] = zintModSmallSigned(tmp, tmpOff + gt + v, slen, n, p, p0i, R2, Rx);
                }
                mpNTT(logn, tmp, tmpOff + tn_offset, tmp, tmpOff + gm_offset, p, p0i);
                tn_offset += n;
            }

            System.arraycopy(tmp, tmpOff + gm_offset + n, tmp, tmpOff + gt, (slen + 1) * n);
        }
    // * Reduce F and G repeatedly.
    // int FGlen = llen;        int loop = 0;        while (true)        {
            loop++;
            /*
             * Convert the current F and G into fixed-point. We want
             * to apply scaling scale_FG + scale_x.
             */
            int[] divRem = new int[2];
            DIVREM31(divRem, scale_FG);
            int tlen = divRem[0];
            int toff = divRem[1];

            poly_big_to_fixed(logn, rt, rt1, tmp, tmpOff + Ft + tlen * n, FGlen - tlen, scale_x + toff);
            poly_big_to_fixed(logn, rt, rt2, tmp, tmpOff + Gt + tlen * n, FGlen - tlen, scale_x + toff);

            // Compute k
            vectFFT(logn, rt, rt1);
            vectFFT(logn, rt, rt2);
            vect_mul_fft(logn, rt, rt1, rt, rt3);
            vect_mul_fft(logn, rt, rt2, rt, rt4);
            vect_add(logn, rt, rt2, rt, rt1);
            vectIFFT(logn, rt, rt2);
            for (int u = 0; u < n; u++)
            {
                tmp[tmpOff + k_offset + u] = fxr_round(rt[rt2 + u]);
            }

            // Apply reduction
            int scale_k = scale_FG - scale_fg;
            if (depth == 1)
            {
                poly_sub_kfg_scaled_depth1(logn_top, tmp, tmpOff + Ft, tmp, tmpOff + Gt, FGlen, tmp, tmpOff + k_offset, scale_k, f, g, tmp, tmpOff + t2);
            }
            else if (use_sub_ntt)
            {
                poly_sub_scaled_ntt(logn, tmp, tmpOff + Ft, FGlen, tmp, tmpOff + ft, slen, tmp, tmpOff + k_offset, scale_k, tmp, tmpOff + t2);
                poly_sub_scaled_ntt(logn, tmp, tmpOff + Gt, FGlen, tmp, tmpOff + gt, slen, tmp, tmpOff + k_offset, scale_k, tmp, tmpOff + t2);
            }
            else
            {
                poly_sub_scaled(logn, tmp, tmpOff + Ft, FGlen, tmp, tmpOff + ft, slen, tmp, tmpOff + k_offset, scale_k);
                poly_sub_scaled(logn, tmp, tmpOff + Gt, FGlen, tmp, tmpOff + gt, slen, tmp, tmpOff + k_offset, scale_k);
            }
            // Check if reduction is complete
            if (scale_FG <= scale_fg)
            {
                break;
            }
            if (scale_FG <= (scale_fg + prof.reduceBits))
            {
                scale_FG = scale_fg;
            }
            else
            {
                scale_FG -= prof.reduceBits;
            }
            while (FGlen > slen && 31 * (FGlen - slen) > scale_FG - scale_fg + 30)
            {
                FGlen--;
            }
        }
    // Move G to final position
    // Final verification (skip if depth == 1)
    Array::copyOf(tmp,  slen * n);        int Gt_final = slen * n;)        if (depth == 1)        {
            return SOLVE_OK;
        }
    t2 = t1 + n;        int t3 = t2 + n;        int t4 = t3 + n;        SmallPrime prime0 = PRIMES[0];        int p = (int)prime0.p;        int p0i = (int)prime0.p0i;        int R2 = (int)prime0.R2;        int Rx = mpRx31(slen, p, p0i, R2);        mpMkgm(logn, tmp, tmpOff + t4, (int)prime0.g, p, p0i);        if (use_sub_ntt)        {
            t1 = ft;
            for (int u = 0; u < n; u++)
            {
                tmp[tmpOff + t2 + u] = zintModSmallSigned(tmp, tmpOff + Gt_final + u, slen, n, p, p0i, R2, Rx);
            }
            mpNTT(logn, tmp, t2, tmp, t4, p, p0i);
        }
    else        {
            for (int u = 0; u < n; u++)
            {
                tmp[tmpOff + t1 + u] = zintModSmallSigned(tmp, tmpOff + ft + u, slen, n, p, p0i, R2, Rx);
                tmp[tmpOff + t2 + u] = zintModSmallSigned(tmp, tmpOff + Gt_final + u, slen, n, p, p0i, R2, Rx);
            }
            mpNTT(logn, tmp, tmpOff + t1, tmp, tmpOff + t4, p, p0i);
            mpNTT(logn, tmp, tmpOff + t2, tmp, tmpOff + t4, p, p0i);
        }
    for (u in 0..n) {
        tmp[tmpOff + t3 + u] = mpMontyMul(tmp[tmpOff + t1 + u], tmp[tmpOff + t2 + u], p, p0i)
    }
    if (use_sub_ntt)        {
            t1 = gt;
            for (int u = 0; u < n; u++)
            {
                tmp[tmpOff + t2 + u] = zintModSmallSigned(tmp, tmpOff + Ft + u, slen, n, p, p0i, R2, Rx);
            }
            mpNTT(logn, tmp, tmpOff + t2, tmp, tmpOff + t4, p, p0i) {
    }
    else        {
            for (int u = 0; u < n; u++)
            {
                tmp[tmpOff + t1 + u] = zintModSmallSigned(tmp, tmpOff + gt + u, slen, n, p, p0i, R2, Rx);
                tmp[tmpOff + t2 + u] = zintModSmallSigned(tmp, tmpOff + Ft + u, slen, n, p, p0i, R2, Rx);
            }
            mpNTT(logn, tmp, tmpOff + t1, tmp, tmpOff + t4, p, p0i);
            mpNTT(logn, tmp, tmpOff + t2, tmp, tmpOff + t4, p, p0i);
        }
    int rv = mpMontyMul(prof.q, 1, p, p0i);        for (int u = 0; u < n; u++)        {
            int x = mpMontyMul(tmp[tmpOff + t1 + u], tmp[tmpOff + t2 + u], p, p0i);
            if (mpSub(tmp[tmpOff + t3 + u], x, p) != rv)
            {
                return SOLVE_ERR_REDUCE;
            }
        }
    return SOLVE_OK
    }

    static public func mpMkgmigm(logn: Int64, gm: Array<Int64>, gmOffset: Int64, igm: Array<Int64>, igmOffset: Int64, g: Int64, ig: Int64, p: Int64, p0i: Int64) {
    let n: Int64 = 1 << logn
    for (j in 0..10) {
        g = mpMontyMul(g, g, p, p0i)
        ig = mpMontyMul(ig, ig, p, p0i)
    }
    let k: Int64 = 10 - logn
    let x1: Int64 = mpR(p)
    let x2: Int64 = mpHR(p)
    let u: Int64 = 0
    while (true)        {
            int v = REV10[u << k];
            gm[gmOffset + v] = x1;
            igm[igmOffset + v] = x2;
            u++;
            if (u >= n)
            {
                break;
            }
            x1 = mpMontyMul(x1, g, p, p0i);
            x2 = mpMontyMul(x2, ig, p, p0i) {
    }
    }

    static public func inner_fxr_div(x: Int64, y: Int64): Int64 {
    let sx: Int64 = x >>> 63
    x = (x ^ -sx) + sx
    let sy: Int64 = y >>> 63
    y = (y ^ -sy) + sy
    let q: Int64 = 0
    let num: Int64 = x >>> 31
    var i = 63
    while (i >= 33) {
        let b: Int64 = 1 - ((num - y) >>> 63)
        q |= b << i
        num -= y & -b
        num <<= 1
        num |= (x >>> (i - 33)) & 1
        i--
    }
    var i = 32
    while (i >= 0) {
        let b: Int64 = 1 - ((num - y) >>> 63)
        q |= b << i
        num -= y & -b
        num <<= 1
        i--
    }
    let b: Int64 = 1 - ((num - y) >>> 63)
    q += b
    sx ^= sy
    q = (q ^ -sx) + sx
    return q
    }

    static public func poly_big_to_fixed(logn: Int64, d: Array<Int64>, dOff: Int64, f: Array<Int64>, fOff: Int64, len: Int64, sc: Int64) {
    let n: Int64 = 1 << logn
    if (len == 0)        {
            Arrays.fill(d, dOff, dOff + n, 0) {
        ;
            return
    }
    // * We split the bit length into sch and scl such that:
         *   sc = 31*sch + scl
         * We also want scl in the 1..31 range, not 0..30. It may happen
         * that sch becomes -1, which will "wrap around" (harmlessly).
    // int sch, scl;
    let tmp: Array<Int64> = Array<Int64>(2)
    DIVREM31(tmp, sc)
    sch = tmp[0]
    scl = tmp[1]
    // Adjust scl to be in range [1, 31]
    e [1, 31]        int z = (scl - 1) >>> 31
    // -1 if scl==0, 0 otherwise
    sch -= z
    scl |= 31 & -z
    // If scl was 0, set it to 31
    let t0: Int64 = (sch - 1) & 0xFFFFFF
    let t1: Int64 = sch & 0xFFFFFF
    let t2: Int64 = (sch + 1) & 0xFFFFFF
    for (u in 0..n) {
        let w0: Int64 = 0, w1 = 0, w2 = 0
        // Extract words at positions t0, t1, t2
        ns t0, t1, t2            for (int v = 0; v < len; v++)            {
                int w = f[fOff + u + (v << logn)];  // f[v * n]

                // Constant-time selection based on word index
                int mask0 = ((v ^ t0) - 1) >>> 31;  // -1 if v == t0, 0 otherwise
                int mask1 = ((v ^ t1) - 1) >>> 31;
                int mask2 = ((v ^ t2) - 1) >>> 31;

                w0 |= w & -mask0;
                w1 |= w & -mask1;
                w2 |= w & -mask2;
            }
        // * If there were not enough words for the requested
             * scaling, then we must supply copies with the proper
             * sign.
        // int lastWordIndex = (len - 1) << logn;
        let lastWord: Int64 = f[fOff + u + lastWordIndex]
        let ws: Int64 = -(lastWord >>> 30) >>> 1
        // Sign extension word
        // Conditionally apply sign extension
        ign extension            int mask0 = -((len - sch) >>> 31)
        // -1 if len < sch
        let mask1: Int64 = -((len - sch - 1) >>> 31)
        // -1 if len < sch+1
        let mask2: Int64 = -((len - sch - 2) >>> 31)
        // -1 if len < sch+2
        w0 |= ws & mask0
        w1 |= ws & mask1
        w2 |= ws & mask2
        // * Sign-extend w2 to ensure the sign bit is properly
             * set in the fixed-point value.
        // w2 |= (w2 & 0x40000000L) << 1;
        // * Assemble the 64-bit value with the shifts.
             * Since the shift count (scl) is guaranteed to be in 1..31,
             * we do not have special cases to handle.
        // int xl = (w0 >>> (scl - 1)) | (w1 << (32 - scl));
        let xh: Int64 = (w1 >>> scl) | (w2 << (31 - scl))
        // Combine into 64-bit fixed-point value
        d-point value            long value = ((long)xl & 0xFFFFFFFFL) | (((long)xh & 0xFFFFFFFFL) << 32)
        d[dOff + u] = value
        // Move to next coefficient
        // In the original code: f++ moves to next coefficient
        // Since we're using array indexing, we don't need to modify f
        t coefficient coefficient
    }
    }

    static public func DIVREM31(result: Array<Int64>, x: Int64) {
    let q: Int64 = ((x * 67651L) >>> 21).toInt64()
    let r: Int64 = x - 31 * q
    result[0] = q
    result[1] = r
    }

    static public func poly_max_bitlength(logn: Int64, f: Array<Int64>, fOff: Int64, flen: Int64): Int64 {
    if (flen == 0) {
        return 0
    }
    let n: Int64 = 1 << logn
    let t: Int64 = 0
    let tk: Int64 = 0
    for (u in 0..n) {
        // Extend sign bit into a 31-bit mask
        let m: Int64 = -(f[fOff + u + ((flen - 1) << logn)] >>> 30) & 0x7FFFFFFF
        // Get top non-zero sign-adjusted word, with index
        d, with index            int c = 0
        let ck: Int64 = 0
        for (v in 0..flen) {
            let w: Int64 = f[fOff + u + (v << logn)] ^ m
            // sign-adjusted word
            let nz: Int64 = ((w - 1) >>> 31) - 1
            // 0xFFFFFFFF if w != 0, else 0
            c ^= nz & (c ^ w)
            ck ^= nz & (ck ^ v)
        }
        // If ck > tk, or tk == ck but c > t, then (c,ck) must
        // replace (t,tk) as current candidate for top word/index
        n (c,ck) mustp word/index            int rr = tbmask((tk - ck) | (((tk ^ ck) - 1) & (t - c)))
        t ^= rr & (t ^ c)
        tk ^= rr & (tk ^ ck)
    }
    // Get bit length of the top word (which has been sign-adjusted)
    // and return the result
    adjusted)e result        return 31 * tk + 32 - Integers.numberOfLeadingZeros(t)
    }

    static public func fxr_sqr(x: Int64): Int64 {
    let xl: Int64 = x & 0xFFFFFFFFL
    // Extract low 32 bits (unsigned)
    let xh: Int64 = (x >>> 32).toInt64()
    // Extract high 32 bits (signed)
    let z0: Int64 = (xl * xl) >>> 32
    // Unsigned multiplication and shift
    let z1: Int64 = xl * (long)xh
    // Signed multiplication
    let z3: Int64 = ((long)xh * (long)xh) << 32
    // Signed multiplication and shift
    return z0 + (z1 << 1) + z3
    // Combine results
    }

    static public func vect_mul2e(logn: Int64, a: Array<Int64>, aOff: Int64, e: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        a[u + aOff] = fxr_mul2e(a[u + aOff], e)
    }
    }

    static public func fxr_mul2e(x: Int64, n: Int64): Int64 {
    return x << n
    }

    static public func vect_norm_fft(logn: Int64, d: Array<Int64>, dPos: Int64, a: Array<Int64>, aPos: Int64, b: Array<Int64>, bPos: Int64) {
    let hn: Int64 = 1 << (logn - 1)
    for (u in 0..hn) {
        // Calculate squared norms for complex numbers in a and b
        let aRealSqr: Int64 = fxr_sqr(a[aPos + u])
        let aImagSqr: Int64 = fxr_sqr(a[aPos + u + hn])
        let bRealSqr: Int64 = fxr_sqr(b[bPos + u])
        let bImagSqr: Int64 = fxr_sqr(b[bPos + u + hn])
        // Sum the squared components
        ed components            long aNorm = fxr_add(aRealSqr, aImagSqr)
        let bNorm: Int64 = fxr_add(bRealSqr, bImagSqr)
        // Store the total norm
        he total norm            d[dPos + u] = fxr_add(aNorm, bNorm)
    }
    }

    static public func fxr_add(x: Int64, y: Int64): Int64 {
    return x + y
    }

    static public func fxr_div(x: Int64, y: Int64): Int64 {
    return inner_fxr_div(x, y)
    }

    static public func fxr_neg(x: Int64): Int64 {
    return -x
    }

    static public func vect_mul_fft(logn: Int64, a: Array<Int64>, aPos: Int64, b: Array<Int64>, bPos: Int64) {
    let hn: Int64 = 1 << (logn - 1)
    for (u in 0..hn) {
        let xRe: Int64 = a[aPos + u]
        let xIm: Int64 = a[aPos + u + hn]
        let yRe: Int64 = b[bPos + u]
        let yIm: Int64 = b[bPos + u + hn]
        let z0: Int64 = fxrMulInline(xRe, yRe)
        let z1: Int64 = fxrMulInline(xIm, yIm)
        let z2: Int64 = fxrMulInline(xRe + xIm, yRe + yIm)
        a[aPos + u]      = z0 - z1
        a[aPos + u + hn] = z2 - (z0 + z1)
    }
    }

    static public func vect_add(logn: Int64, a: Array<Int64>, aOff: Int64, b: Array<Int64>, bOff: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        a[u + aOff] += b[u + bOff]
    }
    }

    static public func fxr_round(x: Int64): Int64 {
    x += 0x80000000L
    return (x >>> 32).toInt64()
    }

    static public func poly_sub_kfg_scaled_depth1(logn_top: Int64, F: Array<Int64>, fOff: Int64, G: Array<Int64>, gOff: Int64, FGlen: Int64, k: Array<Int64>, kOff: Int64, sc: Int64, f: Array<Int8>, g: Array<Int8>, tmp: Array<Int64>, tmpOff: Int64) {
    let logn: Int64 = logn_top - 1
    let n: Int64 = 1 << logn
    let hn: Int64 = n >>> 1
    let gm: Int64 = tmpOff
    let t1: Int64 = gm + n
    let t2: Int64 = t1 + n
    // * Step 1: convert F and G to RNS. Since FGlen is equal to 1 or 2,
         * we do it with some specialized code. We assume that the RNS
         * representation does not lose information (i.e. each signed
         * coefficient is lower than (p0*p1)/2, with FGlen = 2 and the two
         * prime moduli are p0 and p1).
    // if (FGlen == 1)        {
            int p = (int)PRIMES[0].p;
            for (int u = 0; u < n; u++)
            {
                int xf = F[u + fOff];
                int xg = G[u + gOff];
                xf |= (xf & 0x40000000) << 1;
                xg |= (xg & 0x40000000) << 1;
                F[u + fOff] = mp_set(xf, p);
                G[u + gOff] = mp_set(xg, p);
            }
        }
    else        {
            int p0 = (int)PRIMES[0].p;
            int p0_0i = (int)PRIMES[0].p0i;
            int z0 = mpHalf((int)PRIMES[0].R2, p0);
            int p1 = (int)PRIMES[1].p;
            int p1_0i = (int)PRIMES[1].p0i;
            int z1 = mpHalf((int)PRIMES[1].R2, p1);

            for (int u = 0; u < n; u++)
            {
                int xl = F[u + fOff];
                int xh = F[u + fOff + n] | ((F[u + fOff + n] & 0x40000000) << 1);
                int yl0 = xl - (p0 & ~tbmask(xl - p0));
                int yh0 = mp_set(xh, p0);
                int r0 = mpAdd(yl0, mpMontyMul(yh0, z0, p0, p0_0i), p0);
                int yl1 = xl - (p1 & ~tbmask(xl - p1));
                int yh1 = mp_set(xh, p1);
                int r1 = mpAdd(yl1, mpMontyMul(yh1, z1, p1, p1_0i), p1);
                F[u + fOff] = r0;
                F[u + fOff + n] = r1;

                xl = G[u + gOff];
                xh = G[u + gOff + n] | ((G[u + gOff + n] & 0x40000000) << 1);
                yl0 = xl - (p0 & ~tbmask(xl - p0));
                yh0 = mp_set(xh, p0);
                r0 = mpAdd(yl0, mpMontyMul(yh0, z0, p0, p0_0i), p0);
                yl1 = xl - (p1 & ~tbmask(xl - p1));
                yh1 = mp_set(xh, p1);
                r1 = mpAdd(yl1, mpMontyMul(yh1, z1, p1, p1_0i), p1);
                G[u + gOff] = r0;
                G[u + gOff + n] = r1;
            }
        }
    // * Step 2: for FGlen small primes, convert F and G to RNS+NTT,
         * and subtract (2^sc)*(ft,gt). The (ft,gt) polynomials are computed
         * in RNS+NTT dynamically.
    // for (int u = 0; u < FGlen; u++)        {
            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;
            int R3 = mpMontyMul(R2, R2, p, p0i);
            mpMkgm(logn, tmp, gm, (int)prime.g, p, p0i);

            /*
             * k <- (2^sc)*k (and into NTT).
             */
            int scv = mpMontyMul(1 << (sc & 31), R2, p, p0i);
            for (int m = sc >>> 5; m > 0; m--)
            {
                scv = mpMontyMul(scv, R2, p, p0i);
            }
            for (int v = 0; v < n; v++)
            {
                int x = mp_set(k[v + kOff], p);
                k[v + kOff] = mpMontyMul(scv, x, p, p0i);
            }
            mpNTT(logn, k, kOff, tmp, gm, p, p0i);

            /*
             * Convert F and G to NTT.
             */
            int Fu = fOff + (u << logn);
            int Gu = gOff + (u << logn);
            mpNTT(logn, F, Fu, tmp, gm, p, p0i);
            mpNTT(logn, G, Gu, tmp, gm, p, p0i);

            /*
             * Given the top-level f, we obtain ft = N(f) (the f at
             * depth 1) with:
             *    f = f_e(X^2) + X*f_o(X^2)
             * with f_e and f_o being modulo X^n+1. Then:
             *    N(f) = f_e^2 - X*f_o^2
             * The NTT representation of X is obtained from the gm[] tab:
             *    NTT(X)[2*j + 0] = gm[j + n/2]
             *    NTT(X)[2*j + 1] = -NTT(X)[2*j + 0]
             * Note that the values in gm[] are in Montgomery
             * representation.
             */
            for (int v = 0; v < n; v++)
            {
                tmp[t1 + v] = mp_set(f[(v << 1)], p);
                tmp[t2 + v] = mp_set(f[(v << 1) + 1], p);
            }
            mpNTT(logn, tmp, t1, tmp, gm, p, p0i);
            mpNTT(logn, tmp, t2, tmp, gm, p, p0i);

            for (int v = 0; v < hn; v++)
            {
                int xe0 = tmp[t1 + (v << 1)];
                int xe1 = tmp[t1 + (v << 1) + 1];
                int xo0 = tmp[t2 + (v << 1)];
                int xo1 = tmp[t2 + (v << 1) + 1];
                int xv0 = tmp[gm + hn + v];
                int xv1 = p - xv0;
                xe0 = mpMontyMul(xe0, xe0, p, p0i);
                xe1 = mpMontyMul(xe1, xe1, p, p0i);
                xo0 = mpMontyMul(xo0, xo0, p, p0i);
                xo1 = mpMontyMul(xo1, xo1, p, p0i);
                int xf0 = mpSub(xe0, mpMontyMul(xo0, xv0, p, p0i), p);
                int xf1 = mpSub(xe1, mpMontyMul(xo1, xv1, p, p0i), p);

                int xkf0 = mpMontyMul(mpMontyMul(xf0, k[kOff + (v << 1)], p, p0i), R3, p, p0i);
                int xkf1 = mpMontyMul(mpMontyMul(xf1, k[kOff + (v << 1) + 1], p, p0i), R3, p, p0i);
                F[Fu + (v << 1)] = mpSub(F[Fu + (v << 1)], xkf0, p);
                F[Fu + (v << 1) + 1] = mpSub(F[Fu + (v << 1) + 1], xkf1, p);
            }

            /*
             * Same treatment for G and gt.
             */
            for (int v = 0; v < n; v++)
            {
                tmp[t1 + v] = mp_set(g[(v << 1)], p);
                tmp[t2 + v] = mp_set(g[(v << 1) + 1], p);
            }
            mpNTT(logn, tmp, t1, tmp, gm, p, p0i);
            mpNTT(logn, tmp, t2, tmp, gm, p, p0i);

            for (int v = 0; v < hn; v++)
            {
                int xe0 = tmp[t1 + (v << 1)];
                int xe1 = tmp[t1 + (v << 1) + 1];
                int xo0 = tmp[t2 + (v << 1)];
                int xo1 = tmp[t2 + (v << 1) + 1];
                int xv0 = tmp[gm + hn + v];
                int xv1 = p - xv0;
                xe0 = mpMontyMul(xe0, xe0, p, p0i);
                xe1 = mpMontyMul(xe1, xe1, p, p0i);
                xo0 = mpMontyMul(xo0, xo0, p, p0i);
                xo1 = mpMontyMul(xo1, xo1, p, p0i);
                int xg0 = mpSub(xe0, mpMontyMul(xo0, xv0, p, p0i), p);
                int xg1 = mpSub(xe1, mpMontyMul(xo1, xv1, p, p0i), p);

                int xkg0 = mpMontyMul(mpMontyMul(xg0, k[kOff + (v << 1)], p, p0i), R3, p, p0i);
                int xkg1 = mpMontyMul(mpMontyMul(xg1, k[kOff + (v << 1) + 1], p, p0i), R3, p, p0i);
                G[Gu + (v << 1)] = mpSub(G[Gu + (v << 1)], xkg0, p);
                G[Gu + (v << 1) + 1] = mpSub(G[Gu + (v << 1) + 1], xkg1, p);
            }

            /*
             * Convert back F and G to RNS.
             */
            mpMkigm(logn, tmp, t1, (int)prime.ig, p, p0i);
            mpINTT(logn, F, Fu, tmp, t1, p, p0i);
            mpINTT(logn, G, Gu, tmp, t1, p, p0i);

            /*
             * We replaced k (plain 32-bit) with (2^sc)*k (NTT). We must
             * put it back to its initial value if there should be another
             * iteration.
             */
            if ((u + 1) < FGlen)
            {
                mpINTT(logn, k, kOff, tmp, t1, p, p0i);
                scv = 1 << (-sc & 31);
                for (int m = sc >>> 5; m > 0; m--)
                {
                    scv = mpMontyMul(scv, 1, p, p0i);
                }
                for (int v = 0; v < n; v++)
                {
                    k[v + kOff] = mpNorm(mpMontyMul(scv, k[v + kOff], p, p0i), p);
                }
            }
        }
    // * Output F and G are in RNS (non-NTT), but we want plain integers.
    // if (FGlen == 1)        {
            int p = (int)PRIMES[0].p;
            for (int u = 0; u < n; u++)
            {
                F[u + fOff] = mpNorm(F[u + fOff], p) & 0x7FFFFFFF;
                G[u + gOff] = mpNorm(G[u + gOff], p) & 0x7FFFFFFF;
            }
        }
    else        {
            int p0 = (int)PRIMES[0].p;
            int p1 = (int)PRIMES[1].p;
            int p1_0i = (int)PRIMES[1].p0i;
            int s = (int)PRIMES[1].s;
            long pp = (long)p0 * (long)p1;
            long hpp = pp >>> 1;

            for (int u = 0; u < n; u++)
            {
                /*
                 * Apply CRT with two primes on the coefficient of F.
                 */
                int x0 = F[u + fOff];
                int x1 = F[u + fOff + n];
                int x0m1 = x0 - (p1 & ~tbmask(x0 - p1));
                int y = mpMontyMul(mpSub(x1, x0m1, p1), s, p1, p1_0i);
                long z = (long)x0 + (long)p0 * (long)y;
                z -= pp & -((hpp - z) >>> 63);
                F[u + fOff] = (int)z & 0x7FFFFFFF;
                F[u + fOff + n] = (int)(z >>> 31) & 0x7FFFFFFF;
            }

            for (int u = 0; u < n; u++)
            {
                /*
                 * Apply CRT with two primes on the coefficient of G.
                 */
                int x0 = G[u + gOff];
                int x1 = G[u + gOff + n];
                int x0m1 = x0 - (p1 & ~tbmask(x0 - p1));
                int y = mpMontyMul(mpSub(x1, x0m1, p1), s, p1, p1_0i);
                long z = (long)x0 + (long)p0 * (long)y;
                z -= pp & -((hpp - z) >>> 63);
                G[u + gOff] = (int)z & 0x7FFFFFFF;
                G[u + gOff + n] = (int)(z >>> 31) & 0x7FFFFFFF;
            }
        }
    }

    static public func poly_sub_scaled_ntt(logn: Int64, F: Array<Int64>, FOff: Int64, Flen: Int64, f: Array<Int64>, fOff: Int64, flen: Int64, k: Array<Int64>, kOff: Int64, sc: Int64, tmp: Array<Int64>, tmpOff: Int64) {
    let n: Int64 = 1 << logn
    let tlen: Int64 = flen + 1
    let gm: Int64 = tmpOff
    let igm: Int64 = gm + n
    let fk: Int64 = igm + n
    let t1: Int64 = fk + (tlen << logn)
    // DIVREM31 implementation
    mentation        int sch = (int)(sc / 31)
    let scl: Int64 = sc % 31
    // Compute k*f in fk[], in RNS notation
    notation        for (int u = 0; u < tlen; u++)        {
            SmallPrime prime = PRIMES[u];
            int p = (int)prime.p;
            int p0i = (int)prime.p0i;
            int R2 = (int)prime.R2;

            mpMkgmigm(logn, tmp, gm, tmp, igm, (int)prime.g, (int)prime.ig, p, p0i);

            for (int v = 0; v < n; v++)
            {
                tmp[t1 + v] = mp_set(k[kOff + v], p);
            }
            mpNTT(logn, tmp, t1, tmp, gm, p, p0i);

            int fs = fOff + (u << logn);
            int ff = fk + (u << logn);

            for (int v = 0; v < n; v++)
            {
                int term = mpMontyMul(tmp[t1 + v], f[fs + v], p, p0i);
                tmp[ff + v] = mpMontyMul(term, R2, p, p0i);
            }
            mpINTT(logn, tmp, ff, tmp, igm, p, p0i);
        }
    // Rebuild k*f
    build k*f        zintRebuildCRT(tmp, fk, tlen, n, 1, 1, tmp, t1, PRIMES)
    // Subtract k*f, scaled, from F
    d, from F        for (int u = 0; u < n; u++)        {
            zint_sub_scaled(F, FOff + u, Flen, tmp, fk + u, tlen, n, sch, scl);
        }
    }

    static public func poly_sub_scaled(logn: Int64, F: Array<Int64>, F_offset: Int64, Flen: Int64, f: Array<Int64>, f_offset: Int64, flen: Int64, k: Array<Int64>, k_offset: Int64, sc: Int64) {
    if (flen == 0) {
        return
    }
    let divRem: Array<Int64> = divRem31(sc)
    let sch: Int64 = divRem[0]
    let scl: Int64 = divRem[1]
    if (sch >= Flen) {
        return
    }
    F_offset += sch << logn
    Flen -= sch
    match (logn)        {
        case 1:
        {
            int t0 = 0;
            int t1 = 0;
            int signf0 = -(f[f_offset + (flen << 1) - 2] >>> 30) >>> 1;
            int signf1 = -(f[f_offset + (flen << 1) - 1] >>> 30) >>> 1;
            int k0 = k[k_offset + 0];
            int k1 = k[k_offset + 1];
            long cc0 = 0;
            long cc1 = 0;
            for (int u = 0; u < Flen; u++)
            {
                int f0, f1;
                if (u < flen)
                {
                    f0 = f[f_offset + (u << 1) + 0];
                    f1 = f[f_offset + (u << 1) + 1];
                }
                else
                {
                    f0 = signf0;
                    f1 = signf1;
                }
                int fs0 = ((f0 << scl) & 0x7FFFFFFF) | t0;
                int fs1 = ((f1 << scl) & 0x7FFFFFFF) | t1;
                t0 = f0 >> (31 - scl);
                t1 = f1 >> (31 - scl);

                int F0 = F[F_offset + (u << 1) + 0];
                int F1 = F[F_offset + (u << 1) + 1];
                long z0 = (long)F0 + cc0
                    - (long)fs0 * (long)k0
                    + (long)fs1 * (long)k1;
                long z1 = (long)F1 + cc1
                    - (long)fs0 * (long)k1
                    - (long)fs1 * (long)k0;
                F[F_offset + (u << 1) + 0] = (int)z0 & 0x7FFFFFFF;
                F[F_offset + (u << 1) + 1] = (int)z1 & 0x7FFFFFFF;
                cc0 = z0 >> 31;
                cc1 = z1 >> 31;
            }
            return;
        }

        case 2:
        {
            int t0 = 0;
            int t1 = 0;
            int t2 = 0;
            int t3 = 0;
            int signf0 = -(f[f_offset + (flen << 2) - 4] >>> 30) >>> 1;
            int signf1 = -(f[f_offset + (flen << 2) - 3] >>> 30) >>> 1;
            int signf2 = -(f[f_offset + (flen << 2) - 2] >>> 30) >>> 1;
            int signf3 = -(f[f_offset + (flen << 2) - 1] >>> 30) >>> 1;
            int k0 = k[k_offset + 0];
            int k1 = k[k_offset + 1];
            int k2 = k[k_offset + 2];
            int k3 = k[k_offset + 3];
            long cc0 = 0;
            long cc1 = 0;
            long cc2 = 0;
            long cc3 = 0;
            for (int u = 0; u < Flen; u++)
            {
                int f0, f1, f2, f3;
                if (u < flen)
                {
                    f0 = f[f_offset + (u << 2) + 0];
                    f1 = f[f_offset + (u << 2) + 1];
                    f2 = f[f_offset + (u << 2) + 2];
                    f3 = f[f_offset + (u << 2) + 3];
                }
                else
                {
                    f0 = signf0;
                    f1 = signf1;
                    f2 = signf2;
                    f3 = signf3;
                }
                int fs0 = ((f0 << scl) & 0x7FFFFFFF) | t0;
                int fs1 = ((f1 << scl) & 0x7FFFFFFF) | t1;
                int fs2 = ((f2 << scl) & 0x7FFFFFFF) | t2;
                int fs3 = ((f3 << scl) & 0x7FFFFFFF) | t3;
                t0 = f0 >>> (31 - scl);
                t1 = f1 >>> (31 - scl);
                t2 = f2 >>> (31 - scl);
                t3 = f3 >>> (31 - scl);

                int F0 = F[F_offset + (u << 2) + 0];
                int F1 = F[F_offset + (u << 2) + 1];
                int F2 = F[F_offset + (u << 2) + 2];
                int F3 = F[F_offset + (u << 2) + 3];
                long z0 = (long)F0 + cc0
                    - (long)fs0 * (long)k0
                    + (long)fs1 * (long)k3
                    + (long)fs2 * (long)k2
                    + (long)fs3 * (long)k1;
                long z1 = (long)F1 + cc1
                    - (long)fs0 * (long)k1
                    - (long)fs1 * (long)k0
                    + (long)fs2 * (long)k3
                    + (long)fs3 * (long)k2;
                long z2 = (long)F2 + cc2
                    - (long)fs0 * (long)k2
                    - (long)fs1 * (long)k1
                    - (long)fs2 * (long)k0
                    + (long)fs3 * (long)k3;
                long z3 = (long)F3 + cc3
                    - (long)fs0 * (long)k3
                    - (long)fs1 * (long)k2
                    - (long)fs2 * (long)k1
                    - (long)fs3 * (long)k0;
                F[F_offset + (u << 2) + 0] = (int)z0 & 0x7FFFFFFF;
                F[F_offset + (u << 2) + 1] = (int)z1 & 0x7FFFFFFF;
                F[F_offset + (u << 2) + 2] = (int)z2 & 0x7FFFFFFF;
                F[F_offset + (u << 2) + 3] = (int)z3 & 0x7FFFFFFF;
                cc0 = z0 >> 31;
                cc1 = z1 >> 31;
                cc2 = z2 >> 31;
                cc3 = z3 >> 31;
            }
            return;
        }

        case 3:
        {
            int t0 = 0;
            int t1 = 0;
            int t2 = 0;
            int t3 = 0;
            int t4 = 0;
            int t5 = 0;
            int t6 = 0;
            int t7 = 0;
            int signf0 = -(f[f_offset + (flen << 3) - 8] >>> 30) >>> 1;
            int signf1 = -(f[f_offset + (flen << 3) - 7] >>> 30) >>> 1;
            int signf2 = -(f[f_offset + (flen << 3) - 6] >>> 30) >>> 1;
            int signf3 = -(f[f_offset + (flen << 3) - 5] >>> 30) >>> 1;
            int signf4 = -(f[f_offset + (flen << 3) - 4] >>> 30) >>> 1;
            int signf5 = -(f[f_offset + (flen << 3) - 3] >>> 30) >>> 1;
            int signf6 = -(f[f_offset + (flen << 3) - 2] >>> 30) >>> 1;
            int signf7 = -(f[f_offset + (flen << 3) - 1] >>> 30) >>> 1;
            int k0 = k[k_offset + 0];
            int k1 = k[k_offset + 1];
            int k2 = k[k_offset + 2];
            int k3 = k[k_offset + 3];
            int k4 = k[k_offset + 4];
            int k5 = k[k_offset + 5];
            int k6 = k[k_offset + 6];
            int k7 = k[k_offset + 7];
            long cc0 = 0;
            long cc1 = 0;
            long cc2 = 0;
            long cc3 = 0;
            long cc4 = 0;
            long cc5 = 0;
            long cc6 = 0;
            long cc7 = 0;
            for (int u = 0; u < Flen; u++)
            {
                int f0, f1, f2, f3, f4, f5, f6, f7;
                if (u < flen)
                {
                    f0 = f[f_offset + (u << 3) + 0];
                    f1 = f[f_offset + (u << 3) + 1];
                    f2 = f[f_offset + (u << 3) + 2];
                    f3 = f[f_offset + (u << 3) + 3];
                    f4 = f[f_offset + (u << 3) + 4];
                    f5 = f[f_offset + (u << 3) + 5];
                    f6 = f[f_offset + (u << 3) + 6];
                    f7 = f[f_offset + (u << 3) + 7];
                }
                else
                {
                    f0 = signf0;
                    f1 = signf1;
                    f2 = signf2;
                    f3 = signf3;
                    f4 = signf4;
                    f5 = signf5;
                    f6 = signf6;
                    f7 = signf7;
                }
                int fs0 = ((f0 << scl) & 0x7FFFFFFF) | t0;
                int fs1 = ((f1 << scl) & 0x7FFFFFFF) | t1;
                int fs2 = ((f2 << scl) & 0x7FFFFFFF) | t2;
                int fs3 = ((f3 << scl) & 0x7FFFFFFF) | t3;
                int fs4 = ((f4 << scl) & 0x7FFFFFFF) | t4;
                int fs5 = ((f5 << scl) & 0x7FFFFFFF) | t5;
                int fs6 = ((f6 << scl) & 0x7FFFFFFF) | t6;
                int fs7 = ((f7 << scl) & 0x7FFFFFFF) | t7;
                t0 = f0 >>> (31 - scl);
                t1 = f1 >>> (31 - scl);
                t2 = f2 >>> (31 - scl);
                t3 = f3 >>> (31 - scl);
                t4 = f4 >>> (31 - scl);
                t5 = f5 >>> (31 - scl);
                t6 = f6 >>> (31 - scl);
                t7 = f7 >>> (31 - scl);

                int F0 = F[F_offset + (u << 3) + 0];
                int F1 = F[F_offset + (u << 3) + 1];
                int F2 = F[F_offset + (u << 3) + 2];
                int F3 = F[F_offset + (u << 3) + 3];
                int F4 = F[F_offset + (u << 3) + 4];
                int F5 = F[F_offset + (u << 3) + 5];
                int F6 = F[F_offset + (u << 3) + 6];
                int F7 = F[F_offset + (u << 3) + 7];
                long z0 = (long)F0 + cc0
                    - (long)fs0 * (long)k0
                    + (long)fs1 * (long)k7
                    + (long)fs2 * (long)k6
                    + (long)fs3 * (long)k5
                    + (long)fs4 * (long)k4
                    + (long)fs5 * (long)k3
                    + (long)fs6 * (long)k2
                    + (long)fs7 * (long)k1;
                long z1 = (long)F1 + cc1
                    - (long)fs0 * (long)k1
                    - (long)fs1 * (long)k0
                    + (long)fs2 * (long)k7
                    + (long)fs3 * (long)k6
                    + (long)fs4 * (long)k5
                    + (long)fs5 * (long)k4
                    + (long)fs6 * (long)k3
                    + (long)fs7 * (long)k2;
                long z2 = (long)F2 + cc2
                    - (long)fs0 * (long)k2
                    - (long)fs1 * (long)k1
                    - (long)fs2 * (long)k0
                    + (long)fs3 * (long)k7
                    + (long)fs4 * (long)k6
                    + (long)fs5 * (long)k5
                    + (long)fs6 * (long)k4
                    + (long)fs7 * (long)k3;
                long z3 = (long)F3 + cc3
                    - (long)fs0 * (long)k3
                    - (long)fs1 * (long)k2
                    - (long)fs2 * (long)k1
                    - (long)fs3 * (long)k0
                    + (long)fs4 * (long)k7
                    + (long)fs5 * (long)k6
                    + (long)fs6 * (long)k5
                    + (long)fs7 * (long)k4;
                long z4 = (long)F4 + cc4
                    - (long)fs0 * (long)k4
                    - (long)fs1 * (long)k3
                    - (long)fs2 * (long)k2
                    - (long)fs3 * (long)k1
                    - (long)fs4 * (long)k0
                    + (long)fs5 * (long)k7
                    + (long)fs6 * (long)k6
                    + (long)fs7 * (long)k5;
                long z5 = (long)F5 + cc5
                    - (long)fs0 * (long)k5
                    - (long)fs1 * (long)k4
                    - (long)fs2 * (long)k3
                    - (long)fs3 * (long)k2
                    - (long)fs4 * (long)k1
                    - (long)fs5 * (long)k0
                    + (long)fs6 * (long)k7
                    + (long)fs7 * (long)k6;
                long z6 = (long)F6 + cc6
                    - (long)fs0 * (long)k6
                    - (long)fs1 * (long)k5
                    - (long)fs2 * (long)k4
                    - (long)fs3 * (long)k3
                    - (long)fs4 * (long)k2
                    - (long)fs5 * (long)k1
                    - (long)fs6 * (long)k0
                    + (long)fs7 * (long)k7;
                long z7 = (long)F7 + cc7
                    - (long)fs0 * (long)k7
                    - (long)fs1 * (long)k6
                    - (long)fs2 * (long)k5
                    - (long)fs3 * (long)k4
                    - (long)fs4 * (long)k3
                    - (long)fs5 * (long)k2
                    - (long)fs6 * (long)k1
                    - (long)fs7 * (long)k0;
                F[F_offset + (u << 3) + 0] = (int)z0 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 1] = (int)z1 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 2] = (int)z2 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 3] = (int)z3 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 4] = (int)z4 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 5] = (int)z5 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 6] = (int)z6 & 0x7FFFFFFF;
                F[F_offset + (u << 3) + 7] = (int) {
    }
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        let kf: Int64 = -k[k_offset + u]
        let x_offset: Int64 = F_offset + u
        for (v in 0..n) {
            zint_add_scaled_mul_small(                    F, x_offset, Flen,                    f, f_offset + v, flen, n,                    kf, 0, scl)
            if (u + v == n - 1) {
                x_offset = F_offset;
                    kf = -kf
            }
            else                {
                    x_offset++;
                }
        }
    }
    }

    static public func zint_sub_scaled(x: Array<Int64>, xOffset: Int64, xlen: Int64, y: Array<Int64>, yOffset: Int64, ylen: Int64, stride: Int64, sch: Int64, scl: Int64) {
    if (ylen == 0) {
        return
    }
    let ysign: Int64 = -(y[yOffset + stride * (ylen - 1)] >>> 30) >>> 1
    let tw: Int64 = 0
    let cc: Int64 = 0
    xOffset += sch * stride
    for (u in 0..xlen) {
        // Get the next word of (2^sc)*y
        var wy: Int64
        if (ylen > 0) {
            wy = y[yOffset];
                yOffset += stride;
                ylen--
        }
        else            {
                wy = ysign;
            }
        let wys: Int64 = ((wy << scl) & 0x7FFFFFFF) | tw
        tw = wy >>> (31 - scl)
        let w: Int64 = x[xOffset] - wys - cc
        x[xOffset] = w & 0x7FFFFFFF
        cc = w >>> 31
        xOffset += stride
    }
    }

    static public func divRem31(x: Int64): Array<Int64> {
    let divrem31_x: Int64 = x
    let divrem31_q: Int64 = ((divrem31_x * 67651L) >>> 21).toInt64()
    let q: Int64 = divrem31_q
    let r: Int64 = divrem31_x - 31 * divrem31_q
    return [q, r]
    }

    static public func zint_add_scaled_mul_small(x: Array<Int64>, xOffset: Int64, xlen: Int64, y: Array<Int64>, yOffset: Int64, ylen: Int64, stride: Int64, k: Int64, sch: Int64, scl: Int64) {
    if (ylen == 0) {
        return
    }
    let ysign: Int64 = -(y[yOffset + stride * (ylen - 1)] >>> 30) >>> 1
    let tw: Int64 = 0
    let cc: Int64 = 0
    xOffset += sch * stride
    for (u in 0..xlen) {
        // Get the next word of (2^sc)*y
        var wy: Int64
        if (ylen > 0) {
            wy = y[yOffset];
                yOffset += stride;
                ylen--
        }
        else            {
                wy = ysign;
            }
        let wys: Int64 = ((wy << scl) & 0x7FFFFFFF) | tw
        tw = wy >>> (31 - scl)
        // The expression below does not overflow due to 64-bit arithmetic
        it arithmetic            long z = (long)wys * (long)k + (long)x[xOffset] + (long)cc
        x[xOffset] = (int)z & 0x7FFFFFFF
        xOffset += stride
        // New carry word is a signed right-shift of z
        // In Java, we can directly cast the long to int for the signed shift
        ht-shift of zsigned shift            cc = (int)(z >>> 31)
    }
    }

    static public func solve_NTRU_depth0(prof: HawkParameters, logn: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, tmp: Array<Int64>, tmpOffset: Int64): Int64 {
    let n: Int64 = 1 << logn
    let hn: Int64 = n >>> 1
    // * At depth 0, all values fit on 30 bits, so we work with a
         * single modulus p.
    // SmallPrime prime = PRIMES[0];
    let p: Int64 = prime.p.toInt64()
    let p0i: Int64 = prime.p0i.toInt64()
    let R2: Int64 = prime.R2.toInt64()
    // * Buffer layout:
         *   Fd   F from upper level (hn)
         *   Gd   G from upper level (hn)
         *   ft   f (n)
         *   gt   g (n)
         *   gm   helper for NTT
    // int Fd = tmpOffset;
    let Gd: Int64 = Fd + hn
    let ft: Int64 = Gd + hn
    let gt: Int64 = ft + n
    let gm: Int64 = gt + n
    // * Load f and g, and convert to RNS+NTT.
    // mpMkgm(logn, tmp, gm, (int)prime.g, p, p0i);
    polyMpSetSmall(logn, tmp, ft, f, fOff, p)
    polyMpSetSmall(logn, tmp, gt, g, gOff, p)
    mpNTT(logn, tmp, ft, tmp, gm, p, p0i)
    mpNTT(logn, tmp, gt, tmp, gm, p, p0i)
    // Convert Fd and Gd to RNS+NTT
    o RNS+NTT        polyMpSet(logn - 1, tmp, Fd, p)
    polyMpSet(logn - 1, tmp, Gd, p)
    mpNTT(logn - 1, tmp, Fd, tmp, gm, p, p0i)
    mpNTT(logn - 1, tmp, Gd, tmp, gm, p, p0i)
    // Build the unreduced (F,G) into ft and gt
    ft and gt        for (int u = 0; u < hn; u++)        {
            int fa = tmp[ft + (u << 1) + 0];
            int fb = tmp[ft + (u << 1) + 1];
            int ga = tmp[gt + (u << 1) + 0];
            int gb = tmp[gt + (u << 1) + 1];
            int mFd = mpMontyMul(tmp[Fd + u], R2, p, p0i);
            int mGd = mpMontyMul(tmp[Gd + u], R2, p, p0i);
            tmp[ft + (u << 1) + 0] = mpMontyMul(gb, mFd, p, p0i);
            tmp[ft + (u << 1) + 1] = mpMontyMul(ga, mFd, p, p0i);
            tmp[gt + (u << 1) + 0] = mpMontyMul(fb, mGd, p, p0i);
            tmp[gt + (u << 1) + 1] = mpMontyMul(fa, mGd, p, p0i);
        }
    // * Reorganize buffers:
         *   Fp   unreduced F (RNS+NTT) (n)
         *   Gp   unreduced G (RNS+NTT) (n)
         *   t1   free (n)
         *   t2   NTT support (gm) (n)
         *   t3   free (n)
         *   t4   free (n)
    // int Fp = tmpOffset;
    let Gp: Int64 = Fp + n
    let t1: Int64 = Gp + n
    let t2: Int64 = t1 + n
    // alias on gm
    let t3: Int64 = t2 + n
    let t4: Int64 = t3 + n
    // Copy ft and gt to Fp and Gp
    Fp and Gp        Array::copyOf(tmp,  2 * n)
    // Working modulo p (using the NTT), compute:
    // t1 <- F*adj(f) + G*adj(g)
    // t2 <- f*adj(f) + g*adj(g)
    // t4 <- f (RNS+NTT)
    compute:G*adj(g)g*adj(g)(RNS+NTT)        polyMpSetSmall(logn, tmp, t4, f, fOff, p)
    mpNTT(logn, tmp, t4, tmp, gm, p, p0i)
    // t1 <- F*adj(f) (RNS+NTT)
    // t3 <- f*adj(f) (RNS+NTT)
    (RNS+NTT)RNS+NTT)        for (int u = 0
    u < n
    u++)        {
            int w = mpMontyMul(tmp[t4 + (n - 1) - u], R2, p, p0i);
            tmp[t1 + u] = mpMontyMul(w, tmp[Fp + u], p, p0i);
            tmp[t3 + u] = mpMontyMul(w, tmp[t4 + u], p, p0i);
        }
    // t4 <- g (RNS+NTT)
    // t1 <- t1 + G*adj(g)
    // t3 <- t3 + g*adj(g)
    (RNS+NTT)        polyMpSetSmall(logn, tmp, t4, g, gOff, p);        mpNTT(logn, tmp, t4, tmp, gm, p, p0i); G*adj(g)g*adj(g)        for (int u = 0
    u < n
    u++)        {
            int w = mpMontyMul(tmp[t4 + (n - 1) - u], R2, p, p0i);
            tmp[t1 + u] = mpAdd(tmp[t1 + u], mpMontyMul(w, tmp[Gp + u], p, p0i), p);
            tmp[t3 + u] = mpAdd(tmp[t3 + u], mpMontyMul(w, tmp[t4 + u], p, p0i), p);
        }
    // * Convert back F*adj(f) + G*adj(g) and f*adj(f) + g*adj(g) to
         * plain representation, and move f*adj(f) + g*adj(g) to t2.
    // mpMkigm(logn, tmp, t4, (int)prime.ig, p, p0i);        mpINTT(logn, tmp, t1, tmp, t4, p, p0i);        mpINTT(logn, tmp, t3, tmp, t4, p, p0i);        for (int u = 0;
    u < n
    u++)        {
            /*
             * NOTE: no truncature to 31 bits.
             */
            tmp[t1 + u] = mpNorm(tmp[t1 + u], p);
            tmp[t2 + u] = mpNorm(tmp[t3 + u], p);
        }
    // * Buffer contents:
         *   Fp   unreduced F (RNS+NTT) (n)
         *   Gp   unreduced G (RNS+NTT) (n)
         *   t1   F*adj(f) + G*adj(g) (plain, 32-bit) (n)
         *   t2   f*adj(f) + g*adj(g) (plain, 32-bit) (n)
    // * We need to divide t1 by t2, and round the result. We convert
         * them to FFT representation, downscaled by 2^10 (to avoid overflows).
         * We first convert f*adj(f) + g*adj(g), which is auto-adjoint;
         * thus, its FFT representation only has half-size.
    // Persistent fixed-point scratch (the C aliases this over tmp); the int
    // data and FFT scratch occupy disjoint regions, so no bulk sync is needed.
    // */ the int needed.        long[] rt = new long[(tmp.length - tmpOffset) >>> 1];        int rt3 = t3 >>> 1;        for (int u = 0;
    u < n
    u++)        {
            rt[rt3 + u] = (long)tmp[t2 + u] << 22;
        }
    // * Buffer contents:
         *   Fp    unreduced F (RNS+NTT) (n)
         *   Gp    unreduced G (RNS+NTT) (n)
         *   t1    F*adj(f) + G*adj(g) (plain, 32-bit) (n)
         *   rt2   f*adj(f) + g*adj(g) (FFT, auto-ajdoint) (hn fxr values = n)
         *   rt3   free (n fxr values = 2*n)
    // * Convert F*adj(f) + G*adj(g) to FFT (scaled by 2^10) (into rt3).
    vectFFT(logn, rt, rt3);        int rt2 = t2 >>> 1;        Array::copyOf(rt,  hn);        */        */        for (int u = 0
    u < n
    u++)        {
            long x = (long)tmp[t1 + u] << 22;
            rt[rt3 + u] = x;
        }
    // * Divide F*adj(f) + G*adj(g) by f*adj(f) + g*adj(g) and round
         * the result into t1, with conversion to RNS.
    vectFFT(logn, rt, rt3);        */        vectDivAutoAdjFFT(logn, rt, rt3, rt, rt2);        vectIFFT(logn, rt, rt3);        for (int u = 0
    u < n
    u++)        {
            tmp[t1 + u] = mp_set(fxr_round(rt[rt3 + u]), p);
        }
    // * Buffer contents:
         *   Fp    unreduced F (RNS+NTT) (n)
         *   Gp    unreduced G (RNS+NTT) (n)
         *   t1    k (RNS) (n)
         *   t2    free (n)
         *   t3    free (n)
         *   t4    free (n)
    // * Convert k to RNS+NTT+Montgomery.
    // */        mpMkgm(logn, tmp, t4, (int)prime.g, p, p0i);        mpNTT(logn, tmp, t1, tmp, t4, p, p0i);        for (int u = 0;
    u < n
    u++)        {
            tmp[t1 + u] = mpMontyMul(tmp[t1 + u], R2, p, p0i);
        }
    // * Subtract k*f from F and k*g from G.
         * We also compute f*G - g*F (in RNS+NTT) to check that the solution
         * is correct.
    // for (int u = 0;
    u < n
    u++)        {
            tmp[t2 + u] = mp_set(f[fOff + u], p);
            tmp[t3 + u] = mp_set(g[gOff + u], p);
        }
    mpNTT(logn, tmp, t2, tmp, t4, p, p0i);        mpNTT(logn, tmp, t3, tmp, t4, p, p0i);        int rv = mpMontyMul(prof.q, 1, p, p0i);        for (int u = 0
    u < n
    u++)        {
            tmp[Fp + u] = mpSub(tmp[Fp + u], mpMontyMul(tmp[t1 + u], tmp[t2 + u], p, p0i), p);
            tmp[Gp + u] = mpSub(tmp[Gp + u], mpMontyMul(tmp[t1 + u], tmp[t3 + u], p, p0i), p);
            int x = mpSub(
                mpMontyMul(tmp[t2 + u], tmp[Gp + u], p, p0i),
                mpMontyMul(tmp[t3 + u], tmp[Fp + u], p, p0i), p);
            if (x != rv)
            {
                return SOLVE_ERR_REDUCE;
            }
        }
    // Convert back F and G into normal representation
    sentation        mpMkigm(logn, tmp, t4, (int)prime.ig, p, p0i);        mpINTT(logn, tmp, Fp, tmp, t4, p, p0i);        mpINTT(logn, tmp, Gp, tmp, t4, p, p0i);        polyMpNorm(logn, tmp, Fp, p);        polyMpNorm(logn, tmp, Gp, p);        return SOLVE_OK
    }

    static public func polyMpSet(logn: Int64, f: Array<Int64>, fOffset: Int64, p: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        let x: Int64 = f[fOffset + u]
        // Sign extension: if bit 30 is set, set bit 31 to make it negative in two's complement
        s complement            x |= (x & 0x40000000) << 1
        // Convert to signed integer and then set modulo p
        set modulo p            f[fOffset + u] = mp_set(x, p)
    }
    }

    static public func vectDivAutoAdjFFT(logn: Int64, a: Array<Int64>, aOffset: Int64, b: Array<Int64>, bOffset: Int64) {
    let hn: Int64 = 1 << (logn - 1)
    for (u in 0..hn) {
        a[aOffset + u] = fxr_div(a[aOffset + u], b[bOffset + u])
        a[aOffset + u + hn] = fxr_div(a[aOffset + u + hn], b[bOffset + u])
    }
    }

    static public func polyMpNorm(logn: Int64, f: Array<Int64>, fOffset: Int64, p: Int64) {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        f[fOffset + u] = mpNorm(f[fOffset + u], p) & 0x7FFFFFFF
    }
    }

    static public func solve_NTRU(prof: HawkParameters, logn: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, tmp: Array<Int64>, tmpOffset: Int64): Int64 {
    let n: Int64 = 1 << logn
    // Solve at the deepest level first
    vel first        int err = solve_NTRU_deepest(prof, logn, f, fOff, g, gOff, tmp, tmpOffset)
    if (err != SOLVE_OK) {
        return err
    }
    // Solve intermediate levels recursively
    cursively        int depth = logn
    while (depth-- > 1)        {
            err = solve_NTRU_intermediate(prof, logn, f, fOff, g, gOff, depth, tmp, tmpOffset);
            if (err != SOLVE_OK) {
        return err
        }
    }
    // Solve at depth 0
    t depth 0        err = solve_NTRU_depth0(prof, logn, f, fOff, g, gOff, tmp, tmpOffset)
    if (err != SOLVE_OK) {
        return err
    }
    // * F and G are at the start of tmp[] (plain, 31 bits per value).
         * We need to convert them to 8-bit representation, and check
         * that they are within the expected range.
    // Allocate space for F and G as 8-bit values
    // it values        byte[] tmpBytes = Pack.intToLittleEndian(tmp);
    let F: Int64 = n * 2 * 4
    let G: Int64 = F + n
    let lim: Int64 = prof.coeffFgLimit[logn]
    // Convert from 31-bit big integer representation to 8-bit small integers
    integers        if (!polyBigToSmall(logn, tmpBytes, F, tmp, tmpOffset, lim))        {
            return SOLVE_ERR_LIMIT;
        }
    if (!polyBigToSmall(logn, tmpBytes, G, tmp, tmpOffset + n, lim)) {
        return SOLVE_ERR_LIMIT
    }
    Pack.littleEndianToInt(tmpBytes, 0, tmp, 0, tmp.size)
    Array::copyOf(tmp,  n >>> 1)
    // 2*n / 4
    return SOLVE_OK
    }

    static public func polyBigToSmall(logn: Int64, d: Array<Int8>, dOffset: Int64, s: Array<Int64>, sOffset: Int64, lim: Int64): Bool {
    let n: Int64 = 1 << logn
    for (u in 0..n) {
        let x: Int64 = s[sOffset + u]
        // Sign extension: if bit 30 is set, set bit 31 to make it negative in two's complement
        's complement
            x |= (x & 0x40000000) << 1;

            // Convert to signed integer (Java integers are already signed)
            int z = x;

            // Check if the value is within the allowed range [-lim, lim]
            if (z < -lim || z > lim)
            {
                return false;
            }

            // Convert to 8-bit (truncation is safe since we checked the range)
            d[dOffset + u] = (byte)z;
        }
        return true
    }
    }

    static public func processChunk(shake: SHAKEDigest, f: Array<Int8>, g: Array<Int8>, j: Int64, uLimit: Int64, fSize: Int64, shift: Int64, chunkSize: Int64, subtract: Int64) {
    let qb: Array<Int8> = Array<Int8>(8)
    let vv: Array<Int8> = Array<Int8>(chunkSize)
    for (u in 0..uLimit) {
        // Note: adjusted step
        shake.doOutput(qb, 0, 8)
        let q: Int64 = dec64le(qb, 0)
        // Bit manipulation to convert random bytes to coefficients
        let q: coefficients = (q & 0x5555555555555555L) + ((q >>> 1) & 0x5555555555555555L)
        q = (q & 0x3333333333333333L) + ((q >>> 2) & 0x3333333333333333L)
        // Additional steps for higher dimensions
        er dimensions            if (chunkSize == 4)            {
                q = (q & 0x0F0F0F0F0F0F0F0FL) + ((q >>> 4) & 0x0F0F0F0F0F0F0F0FL);
                q = (q & 0x00FF00FF00FF00FFL) + ((q >>> 8) & 0x00FF00FF00FF00FFL);
            }
        else if (chunkSize == 8)            {
                q = (q & 0x0F0F0F0F0F0F0F0FL) + ((q >>> 4) & 0x0F0F0F0F0F0F0F0FL);
            }
        // Extract coefficients
        coefficients            for (int i = 0; i < chunkSize; i++)            {
                int val;
                if (chunkSize == 16)
                {
                    val = (int)(q & 0x0F) - subtract;
                    q >>= 4;
                }
                else if (chunkSize == 8)
                {
                    val = (int)(q & 0xFF) - subtract;
                    q >>= 8;
                }
                else
                { // chunkSize == 4
                    val = (int)(q & 0xFFFF) - subtract;
                    q >>= 16;
                }
                vv[i] = (byte)val;
            }
        // Copy to f or g array
        f or g array            if (u < fSize)            {
                Array::copyOf(vv,  chunkSize);
            }
        else            {
                Array::copyOf(vv,  chunkSize);
            }
    }
    }

    static public func regen_fg_8(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 16
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        shake.update((byte)j)
        // No explicit flip needed in Bouncy Castle - proceed directly to extraction
        o extraction            processChunk(shake, f, g, j, 512, 256, 4, 16, 2)
    }
    }

    static public func regen_fg_9(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 24
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        shake.update((byte)j)
        processChunk(shake, f, g, j, 1024, 512, 3, 8, 4)
    }
    }

    static public func regen_fg_10(f: Array<Int8>, g: Array<Int8>, seed: Array<Int8>) {
    let seedLen: Int64 = 40
    for (j in 0..4) {
        let shake: SHAKEDigest = SHAKEDigest(256)
        shake.update(seed, 0, seedLen)
        shake.update((byte)j)
        processChunk(shake, f, g, j, 2048, 1024, 2, 4, 8)
    }
    }

    static public func Hawk_regen_fg(logn: Int64, f: Array<Int8>, fOff: Int64, g: Array<Int8>, gOff: Int64, seed: Array<Int8>) {
    match (logn)        {
        case 8:
            regen_fg_8(f, g, seed);
            break;
        case 9:
            regen_fg_9(f, g, seed);
            break;
        case 10:
            regen_fg_10(f, g, seed);
            break;
        default:
            throw new IllegalArgumentException("Unsupported logn: " + logn) {
    }
    }

    static public func make_q001(logn: Int64, lim00: Int64, lim01: Int64, lim11: Int64, f: Array<Int8>, fOffset: Int64, g: Array<Int8>, gOffset: Int64, F: Array<Int8>, FOffset: Int64, G: Array<Int8>, GOffset: Int64, tmp: Array<Int64>, tmpOffset: Int64): Bool {
    let n: Int64 = 1 << logn
    let hn: Int64 = n >>> 1
    let prime: SmallPrime = PRIMES[0]
    let p: Int64 = prime.p.toInt64()
    let p0i: Int64 = prime.p0i.toInt64()
    let R2: Int64 = prime.R2.toInt64()
    // Allocate temporary arrays within the tmp buffer
    mp buffer        int t1 = tmpOffset
    let t2: Int64 = t1 + n
    let t3: Int64 = t2 + n
    let t4: Int64 = t3 + n
    let t5: Int64 = t4 + n
    // Generate NTT roots and convert polynomials to modular representation
    sentation        mpMkgm(logn, tmp, t1, (int)prime.g, p, p0i)
    polyMpSetSmall(logn, tmp, t2, f, fOffset, p)
    polyMpSetSmall(logn, tmp, t3, g, gOffset, p)
    polyMpSetSmall(logn, tmp, t4, F, FOffset, p)
    polyMpSetSmall(logn, tmp, t5, G, GOffset, p)
    // Apply NTT to all polynomials
    lynomials        mpNTT(logn, tmp, t2, tmp, t1, p, p0i)
    mpNTT(logn, tmp, t3, tmp, t1, p, p0i)
    mpNTT(logn, tmp, t4, tmp, t1, p, p0i)
    mpNTT(logn, tmp, t5, tmp, t1, p, p0i)
    // Compute q00, q01, q11 in frequency domain
    cy domain        for (int u = 0; u < hn; u++)        {
            int xf = tmp[t2 + u];
            int xfa = tmp[t2 + (n - 1) - u];
            int xg = tmp[t3 + u];
            int xga = tmp[t3 + (n - 1) - u];
            int xF = tmp[t4 + u];
            int xFa = tmp[t4 + (n - 1) - u];
            int xG = tmp[t5 + u];
            int xGa = tmp[t5 + (n - 1) - u];

            // Compute q00 = f*adj(f) + g*adj(g)
            int term1 = mpMontyMul(xf, xfa, p, p0i);
            int term2 = mpMontyMul(xg, xga, p, p0i);
            int xq00 = mpMontyMul(R2, mpAdd(term1, term2, p), p, p0i);

            // Compute q11 = F*adj(F) + G*adj(G)
            term1 = mpMontyMul(xF, xFa, p, p0i);
            term2 = mpMontyMul(xG, xGa, p, p0i);
            int xq11 = mpMontyMul(R2, mpAdd(term1, term2, p), p, p0i);

            // Compute q01 = F*adj(f) + G*adj(g)
            int xq01_0 = mpMontyMul(R2, mpAdd(
                mpMontyMul(xF, xfa, p, p0i),
                mpMontyMul(xG, xga, p, p0i), p), p, p0i);

            // Compute adj(F)*f + adj(G)*g (symmetric to above)
            int xq01_1 = mpMontyMul(R2, mpAdd(
                mpMontyMul(xFa, xf, p, p0i),
                mpMontyMul(xGa, xg, p, p0i), p), p, p0i);

            // Check if q00 is invertible
            if (xq00 == 0)
            {
                return false;
            }

            // Store results (exploiting symmetry for auto-adjoint polynomials)
            tmp[t3 + u] = xq00;
            tmp[t3 + (n - 1) - u] = xq00;  // q00 is auto-adjoint
            tmp[t4 + u] = xq01_0;
            tmp[t4 + (n - 1) - u] = xq01_1; // q01 needs both parts
            tmp[t5 + u] = xq11;
            tmp[t5 + (n - 1) - u] = xq11;   // q11 is auto-adjoint
        }
    // Convert back to normal representation
    sentation        mpMkigm(logn, tmp, t1, (int)prime.ig, p, p0i)
    mpINTT(logn, tmp, t3, tmp, t1, p, p0i)
    mpINTT(logn, tmp, t4, tmp, t1, p, p0i)
    mpINTT(logn, tmp, t5, tmp, t1, p, p0i)
    // Store results in output arrays (q00, q01, q11).
    // q00, q01 are 16-bit, stored packed two-per-int starting at tmp[tmpOffset];
    // q11 is 32-bit, stored at tmp[tmpOffset + n]. These output regions are
    // disjoint from the source regions t3/t4/t5 (at tmpOffset + 2n..5n), so we
    // can pack each coefficient in place rather than round-tripping the whole
    // buffer through a short[] view per iteration (the C code aliases tmp).
    // Check coefficient bounds and store results
    01, q11).Offset];ions are), so wehe wholees tmp).        int q00ShortIdx = tmpOffset << 1;        // short index of q00[0]        int q01ShortIdx = q00ShortIdx + n;       // short index of q01[0]        int q11Offset = tmpOffset + n;           // int index of q11[0] results        for (int u = 0; u < n; u++)        {
            int xq00 = mpNorm(tmp[t3 + u], p);
            int xq01 = mpNorm(tmp[t4 + u], p);
            int xq11 = mpNorm(tmp[t5 + u], p);

            // Check coefficient bounds
            if (u == 0)
            {
                // Special bounds for constant term of q00
                if (xq00 < -32768 || xq00 > 32767)
                {
                    return false;
                }
            }
            else
            {
                // Regular bounds for other coefficients
                if (xq00 <= -lim00 || xq00 >= lim00)
                {
                    return false;
                }
                if (xq11 <= -lim11 || xq11 >= lim11)
                {
                    return false;
                }
            }

            // Check q01 bounds for all coefficients
            if (xq01 <= -lim01 || xq01 >= lim01)
            {
                return false;
            }

            // Store results (convert to appropriate types)
            setPackedShort(tmp, q00ShortIdx + u, (short)xq00);
            setPackedShort(tmp, q01ShortIdx + u, (short)xq01);
            tmp[q11Offset + u] = xq11;          // Store as int32_t
        }
    return true
    }

    static public func setPackedShort(buf: Array<Int64>, shortIdx: Int64, val: Int16) {
    let i: Int64 = shortIdx >>> 1
    if ((shortIdx & 1) == 0)        {
            buf[i] = (buf[i] & 0xFFFF0000) | (val & 0xFFFF) {
    }
    else        {
            buf[i] = (buf[i] & 0x0000FFFF) | (val << 16);
        }
    }

}