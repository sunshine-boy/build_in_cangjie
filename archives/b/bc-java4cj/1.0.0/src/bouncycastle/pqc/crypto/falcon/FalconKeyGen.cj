// FalconKeyGen.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconKeyGen
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Pack

class FalconKeyGen {

    static public func mkn(logn: Int64): Int64 {
    return 1 << logn
    }

    static public func modp_set(x: Int64, p: Int64): Int64 {
    let w: Int64 = x
    w += p & -(w >>> 31)
    return w
    }

    static public func modp_norm(x: Int64, p: Int64): Int64 {
    return (x - (p & (((x - ((p + 1) >>> 1)) >>> 31) - 1)))
    }

    static public func modp_ninv31(p: Int64): Int64 {
    let y: Int64 = 2 - p
    y *= 2 - p * y
    y *= 2 - p * y
    y *= 2 - p * y
    y *= 2 - p * y
    return 0x7FFFFFFF & -y
    }

    static public func modp_R(p: Int64): Int64 {
    // * Since 2^30 < p < 2^31, we know that 2^31 mod p is simply
         * 2^31 - p.
    // return (1 << 31) - p;
    }

    static public func modp_add(a: Int64, b: Int64, p: Int64): Int64 {
    let d: Int64 = a + b - p
    d += p & -(d >>> 31)
    return d
    }

    static public func modp_sub(a: Int64, b: Int64, p: Int64): Int64 {
    let d: Int64 = a - b
    d += p & -(d >>> 31)
    return d
    }

    static public func modp_montymul(a: Int64, b: Int64, p: Int64, p0i: Int64): Int64 {
    long z, w
    var d: Int64
    z = toUnsignedLong(a) * toUnsignedLong(b)
    w = ((z * p0i) & 0x7FFFFFFFL) * p
    d = (int)((z + w) >>> 31) - p
    d += p & -(d >>> 31)
    return d
    }

    static public func modp_R2(p: Int64, p0i: Int64): Int64 {
    var z: Int64
    // * Compute z = 2^31 mod p (this is the value 1 in Montgomery
         * representation), then double it with an addition.
    // z = modp_R(p);
    z = modp_add(z, z, p)
    // * Square it five times to obtain 2^32 in Montgomery representation
         * (i.e. 2^63 mod p).
    // z = modp_montymul(z, z, p, p0i);
    z = modp_montymul(z, z, p, p0i)
    z = modp_montymul(z, z, p, p0i)
    z = modp_montymul(z, z, p, p0i)
    z = modp_montymul(z, z, p, p0i)
    // * Halve the value mod p to get 2^62.
    // z = (z + (p & -(z & 1))) >>> 1;
    return z
    }

    static public func modp_Rx(x: Int64, p: Int64, p0i: Int64, R2: Int64): Int64 {
    var i: Int64
    int r, z
    // * 2^(31*x) = (2^31)*(2^(31*(x-1))); i.e. we want the Montgomery
         * representation of (2^31)^e mod p, where e = x-1.
         * R2 is 2^31 in Montgomery representation.
    // x--;
    r = R2
    z = modp_R(p)
    while ((1 << i) <= x) {
        if ((x & (1 << i)) != 0)            {
                z = modp_montymul(z, r, p, p0i) {
        }
        r = modp_montymul(r, r, p, p0i)
        i++
    }
    return z
    }

    static public func modp_div(a: Int64, b: Int64, p: Int64, p0i: Int64, R: Int64): Int64 {
    int z, e
    var i: Int64
    e = p - 2
    z = R
    while (i >= 0) {
        var z2: Int64
        z = modp_montymul(z, z, p, p0i)
        z2 = modp_montymul(z, b, p, p0i)
        z ^= (z ^ z2) & -(int)((e >>> i) & 1)
        i--
    }
    // * The loop above just assumed that b was in Montgomery
         * representation, i.e. really contained b*R; under that
         * assumption, it returns 1/b in Montgomery representation,
         * which is R/b. But we gave it b in normal representation,
         * so the loop really returned R/(b/R) = R^2/b.
         *
         * We want a/b, so we need one Montgomery multiplication with a,
         * which also remove one of the R factors, and another such
         * multiplication to remove the second R factor.
    // z = modp_montymul(z, 1, p, p0i);
    return modp_montymul(a, z, p, p0i)
    }

    static public func modp_mkgm2(srcgm: Array<Int64>, gm: Int64, srcigm: Array<Int64>, igm: Int64, logn: Int64, g: Int64, p: Int64, p0i: Int64) {
    int u, n
    var k: Int64
    int ig, x1, x2, R2
    n = mkn(logn)
    // * We want g such that g^(2N) = 1 mod p, but the provided
         * generator has order 2048. We must square it a few times.
    // R2 = modp_R2(p, p0i);
    g = modp_montymul(g, R2, p, p0i)
    while (k < 10) {
        g = modp_montymul(g, g, p, p0i)
        k++
    }
    ig = modp_div(R2, g, p, p0i, modp_R(p))
    k = 10 - logn
    x1 = x2 = modp_R(p)
    while (u < n) {
        var v: Int64
        v = REV10[u << k]
        srcgm[gm + v] = x1
        srcigm[igm + v] = x2
        x1 = modp_montymul(x1, g, p, p0i)
        x2 = modp_montymul(x2, ig, p, p0i)
        u++
    }
    }

    static public func modp_NTT2_ext(srca: Array<Int64>, a: Int64, stride: Int64, srcgm: Array<Int64>, gm: Int64, logn: Int64, p: Int64, p0i: Int64) {
    int t, m, n
    if (logn == 0) {
        return
    }
    n = mkn(logn)
    t = n
    while (m < n) {
        int ht, u, v1
        ht = t >> 1
        while (u < m) {
            var s: Int64
            var v: Int64
            int r1, r2
            s = srcgm[gm + m + u]
            r1 = a + v1 * stride
            r2 = r1 + ht * stride
            while (v < ht) {
                int x, y
                x = srca[r1]
                y = modp_montymul(srca[r2], s, p, p0i)
                srca[r1] = modp_add(x, y, p)
                srca[r2] = modp_sub(x, y, p)
                v++, r1 += stride, r2 += stride
            }
            u++, v1 += t
        }
        t = ht
        m <<= 1
    }
    }

    static public func modp_iNTT2_ext(srca: Array<Int64>, a: Int64, stride: Int64, srcigm: Array<Int64>, igm: Int64, logn: Int64, p: Int64, p0i: Int64) {
    int t, m, n, k
    var ni: Int64
    var r: Int64
    if (logn == 0) {
        return
    }
    n = mkn(logn)
    t = 1
    while (m > 1) {
        int hm, dt, u, v1
        hm = m >> 1
        dt = t << 1
        while (u < hm) {
            var s: Int64
            var v: Int64
            int r1, r2
            s = srcigm[igm + hm + u]
            r1 = a + v1 * stride
            r2 = r1 + t * stride
            while (v < t) {
                int x, y
                x = srca[r1]
                y = srca[r2]
                srca[r1] = modp_add(x, y, p)
                srca[r2] = modp_montymul(                        modp_sub(x, y, p), s, p, p0i)
                v++, r1 += stride, r2 += stride
            }
            u++, v1 += dt
        }
        t = dt
        m >>= 1
    }
    // * We need 1/n in Montgomery representation, i.e. R/n. Since
         * 1 <= logn <= 10, R/n is an integer; morever, R/n <= 2^30 < p,
         * thus a simple shift will do.
    // ni = 1 << (31 - logn);
    while (k < n) {
        srca[r] = modp_montymul(srca[r], ni, p, p0i)
        k++, r += stride
    }
    }

    static public func modp_NTT2(srca: Array<Int64>, a: Int64, srcgm: Array<Int64>, gm: Int64, logn: Int64, p: Int64, p0i: Int64) {
    modp_NTT2_ext(srca, a, 1, srcgm, gm, logn, p, p0i)
    }

    static public func modp_iNTT2(srca: Array<Int64>, a: Int64, srcigm: Array<Int64>, igm: Int64, logn: Int64, p: Int64, p0i: Int64) {
    modp_iNTT2_ext(srca, a, 1, srcigm, igm, logn, p, p0i)
    }

    static public func modp_poly_rec_res(srcf: Array<Int64>, f: Int64, logn: Int64, p: Int64, p0i: Int64, R2: Int64) {
    int hn, u
    hn = 1 << (logn - 1)
    while (u < hn) {
        int w0, w1
        w0 = srcf[f + (u << 1)]
        w1 = srcf[f + (u << 1) + 1]
        srcf[f + u] = modp_montymul(modp_montymul(w0, w1, p, p0i), R2, p, p0i)
        u++
    }
    }

    static public func zint_sub(srca: Array<Int64>, a: Int64, srcb: Array<Int64>, b: Int64, len: Int64, ctl: Int64) {
    var u: Int64
    int cc, m
    int aw, w, au
    cc = 0
    m = -ctl
    while (u < len) {
        au = a + u
        aw = srca[au]
        w = aw - srcb[b + u] - cc
        cc = w >>> 31
        aw ^= ((w & 0x7FFFFFFF) ^ aw) & m
        srca[au] = aw
        u++
    }
    }

    static public func zint_mul_small(srcm: Array<Int64>, m: Int64, mlen: Int64, x: Int64): Int64 {
    var u: Int64
    var cc: Int64
    cc = 0
    while (u < mlen) {
        var z: Int64
        z = toUnsignedLong(srcm[m + u]) * toUnsignedLong(x) + cc
        srcm[m + u] = (int)z & 0x7FFFFFFF
        cc = (int)(z >> 31)
        u++
    }
    return cc
    }

    static public func zint_mod_small_unsigned(srcd: Array<Int64>, d: Int64, dlen: Int64, p: Int64, p0i: Int64, R2: Int64): Int64 {
    // * Algorithm: we inject words one by one, starting with the high
         * word. Each step is:
         *  - multiply x by 2^31
         *  - add new word
    // int x = 0;
    let u: Int64 = dlen
    while (u-- > 0)        {
            int w;

            x = modp_montymul(x, R2, p, p0i);
            w = srcd[d + u] - p;
            w += p & -(w >>> 31);
            x = modp_add(x, w, p) {
    }
    return x
    }

    static public func zint_mod_small_signed(srcd: Array<Int64>, d: Int64, dlen: Int64, p: Int64, p0i: Int64, R2: Int64, Rx: Int64): Int64 {
    var z: Int64
    if (dlen == 0) {
        return 0
    }
    z = zint_mod_small_unsigned(srcd, d, dlen, p, p0i, R2)
    z = modp_sub(z, Rx & -(srcd[d + dlen - 1] >>> 30), p)
    return z
    }

    static public func zint_add_mul_small(srcx: Array<Int64>, x: Int64, srcy: Array<Int64>, y: Int64, len: Int64, s: Int64) {
    var u: Int64
    var cc: Int64
    cc = 0
    while (u < len) {
        int xw, yw
        var z: Int64
        xw = srcx[x + u]
        yw = srcy[y + u]
        z = toUnsignedLong(yw) * toUnsignedLong(s) + toUnsignedLong(xw) + toUnsignedLong(cc)
        srcx[x + u] = (int)z & 0x7FFFFFFF
        cc = (int)(z >>> 31)
        u++
    }
    srcx[x + len] = cc
    }

    static public func zint_norm_zero(srcx: Array<Int64>, x: Int64, srcp: Array<Int64>, p: Int64, len: Int64) {
    var u: Int64
    int r, bb
    // * Compare x with p/2. We use the shifted version of p, and p
         * is odd, so we really compare with (p-1)/2; we want to perform
         * the subtraction if and only if x > (p-1)/2.
    // r = 0;
    bb = 0
    u = len
    while (u-- > 0)        {
            int wx, wp, cc;

            /*
             * Get the two words to compare in wx and wp (both over
             * 31 bits exactly).
             */
            wx = srcx[x + u];
            wp = (srcp[p + u] >>> 1) | (bb << 30);
            bb = srcp[p + u] & 1;

            /*
             * We set cc to -1, 0 or 1, depending on whether wp is
             * lower than, equal to, or greater than wx.
             */
            cc = wp - wx;
            cc = ((-cc) >>> 31) | -(cc >>> 31);

            /*
             * If r != 0 then it is either 1 or -1, and we keep its
             * value. Otherwise, if r = 0, then we replace it with cc.
             */
            r |= cc & ((r & 1) - 1) {
    }
    // * At this point, r = -1, 0 or 1, depending on whether (p-1)/2
         * is lower than, equal to, or greater than x. We thus want to
         * do the subtraction only if r = -1.
    // zint_sub(srcx, x, srcp, p, len, r >>> 31);
    }

    static public func zint_rebuild_CRT(srcxx: Array<Int64>, xx: Int64, xlen: Int64, xstride: Int64, num: Int64, normalize_signed: Int64, srctmp: Array<Int64>, tmp: Int64) {
    var u: Int64
    var x: Int64
    srctmp[tmp] = FalconSmallPrimeList.PRIMES[0].p
    while (u < xlen) {
        // 
        // At the entry of each loop iteration:             *  - the first u words of each array have been             *    reassembled;
        // - the first u words of tmp[] contains the             * product of the prime moduli processed so far.             *             * We call 'q' the product of all previous primes.             */            int p, p0i, s, R2;
        var v: Int64
        p = FalconSmallPrimeList.PRIMES[u].p
        s = FalconSmallPrimeList.PRIMES[u].s
        p0i = modp_ninv31(p)
        R2 = modp_R2(p, p0i)
        while (v < num) {
            int xp, xq, xr
            // * xp = the integer x modulo the prime p for this
                 *      iteration
                 * xq = (x mod q) mod p
            // xp = srcxx[x + u];
            xq = zint_mod_small_unsigned(srcxx, x, u, p, p0i, R2)
            // * New value is (x mod q) + q * (s * (xp - xq) mod p)
            // xr = modp_montymul(s, modp_sub(xp, xq, p), p, p0i);
            zint_add_mul_small(srcxx, x, srctmp, tmp, u, xr)
            v++, x += xstride
        }
        // * Update product of primes in tmp[].
        // srctmp[tmp + u] = zint_mul_small(srctmp, tmp, u, p);
        u++
    }
    // * Normalize the reconstructed values around 0.
    // if (normalize_signed != 0)        {
            for (u = 0, x = xx; u < num; u++, x += xstride)
            {
                zint_norm_zero(srcxx, x, srctmp, tmp, xlen);
            }
        }
    }

    static public func zint_negate(srca: Array<Int64>, a: Int64, len: Int64, ctl: Int64) {
    var u: Int64
    int cc, m
    // * If ctl = 1 then we flip the bits of a by XORing with
         * 0x7FFFFFFF, and we add 1 to the value. If ctl = 0 then we XOR
         * with 0 and add 0, which leaves the value unchanged.
    // cc = ctl;
    m = -ctl >>> 1
    while (u < len) {
        var aw: Int64
        aw = srca[a + u]
        aw = (aw ^ m) + cc
        srca[a + u] = aw & 0x7FFFFFFF
        cc = aw >>> 31
        u++
    }
    }

    static public func zint_co_reduce(srca: Array<Int64>, a: Int64, srcb: Array<Int64>, b: Int64, len: Int64, xa: Int64, xb: Int64, ya: Int64, yb: Int64): Int64 {
    var u: Int64
    long cca, ccb
    int nega, negb
    cca = 0
    ccb = 0
    while (u < len) {
        int wa, wb
        long za, zb
        wa = srca[a + u]
        wb = srcb[b + u]
        za = wa * xa + wb * xb + cca
        zb = wa * ya + wb * yb + ccb
        if (u > 0)            {
                srca[a + u - 1] = (int)za & 0x7FFFFFFF;
                srcb[b + u - 1] = (int) {
            zb & 0x7FFFFFFF
        }
        //            cca = *(int64_t *)&za >> 31;
        cca = za >> 31
        //            ccb = *(int64_t *)&zb >> 31;
        ccb = zb >> 31
        u++
    }
    srca[a + len - 1] = (int)cca
    srcb[b + len - 1] = (int)ccb
    nega = (int)(cca >>> 63)
    negb = (int)(ccb >>> 63)
    zint_negate(srca, a, len, nega)
    zint_negate(srcb, b, len, negb)
    return nega | (negb << 1)
    }

    static public func zint_finish_mod(srca: Array<Int64>, a: Int64, len: Int64, srcm: Array<Int64>, m: Int64, neg: Int64) {
    var u: Int64
    int cc, xm, ym
    // * First pass: compare a (assumed nonnegative) with m. Note that
         * if the top word uses 32 bits, subtracting m must yield a
         * value less than 2^31 since a < 2*m.
    // cc = 0;
    while (u < len) {
        cc = (srca[a + u] - srcm[m + u] - cc) >>> 31
        u++
    }
    // * If neg = 1 then we must add m (regardless of cc)
         * If neg = 0 and cc = 0 then we must subtract m
         * If neg = 0 and cc = 1 then we must do nothing
         *
         * In the loop below, we conditionally subtract either m or -m
         * from a. Word xm is a word of m (if neg = 0) or -m (if neg = 1);
         * but if neg = 0 and cc = 1, then ym = 0 and it forces mw to 0.
    // xm = -neg >>> 1;
    ym = -(neg | (1 - cc))
    cc = neg
    while (u < len) {
        int aw, mw
        aw = srca[a + u]
        mw = (srcm[m + u] ^ xm) & ym
        aw = aw - mw - cc
        srca[a + u] = aw & 0x7FFFFFFF
        cc = aw >>> 31
        u++
    }
    }

    static public func zint_co_reduce_mod(srca: Array<Int64>, a: Int64, srcb: Array<Int64>, b: Int64, srcm: Array<Int64>, m: Int64, len: Int64, m0i: Int64, xa: Int64, xb: Int64, ya: Int64, yb: Int64) {
    var u: Int64
    long cca, ccb
    int fa, fb
    // * These are actually four combined Montgomery multiplications.
    // cca = 0;
    ccb = 0
    fa = ((srca[a] * (int)xa + srcb[b] * (int)xb) * m0i) & 0x7FFFFFFF
    fb = ((srca[a] * (int)ya + srcb[b] * (int)yb) * m0i) & 0x7FFFFFFF
    while (u < len) {
        int wa, wb
        long za, zb
        wa = srca[a + u]
        wb = srcb[b + u]
        za = wa * xa + wb * xb                + srcm[m + u] * toUnsignedLong(fa) + cca
        zb = wa * ya + wb * yb                + srcm[m + u] * toUnsignedLong(fb) + ccb
        if (u > 0)            {
                srca[a + u - 1] = (int)za & 0x7FFFFFFF;
                srcb[b + u - 1] = (int) {
            zb & 0x7FFFFFFF
        }
        cca = za >> 31
        ccb = zb >> 31
        u++
    }
    srca[a + len - 1] = (int)cca
    srcb[b + len - 1] = (int)ccb
    // * At this point:
         *   -m <= a < 2*m
         *   -m <= b < 2*m
         * (this is a case of Montgomery reduction)
         * The top words of 'a' and 'b' may have a 32-th bit set.
         * We want to add or subtract the modulus, as required.
    // zint_finish_mod(srca, a, len, srcm, m, (int)(cca >>> 63));
    zint_finish_mod(srcb, b, len, srcm, m, (int)(ccb >>> 63))
    }

    static public func zint_bezout(srcu: Array<Int64>, u: Int64, srcv: Array<Int64>, v: Int64, srcx: Array<Int64>, x: Int64, srcy: Array<Int64>, y: Int64, len: Int64, srctmp: Array<Int64>, tmp: Int64): Int64 {
    // * Algorithm is an extended binary GCD. We maintain 6 values
         * a, b, u0, u1, v0 and v1 with the following invariants:
         *
         *  a = x*u0 - y*v0
         *  b = x*u1 - y*v1
         *  0 <= a <= x
         *  0 <= b <= y
         *  0 <= u0 < y
         *  0 <= v0 < x
         *  0 <= u1 <= y
         *  0 <= v1 < x
         *
         * Initial values are:
         *
         *  a = x   u0 = 1   v0 = 0
         *  b = y   u1 = y   v1 = x-1
         *
         * Each iteration reduces either a or b, and maintains the
         * invariants. Algorithm stops when a = b, at which point their
         * common value is GCD(a,b) and (u0,v0) (or (u1,v1)) contains
         * the values (u,v) we want to return.
         *
         * The formal definition of the algorithm is a sequence of steps:
         *
         *  - If a is even, then:
         *        a <- a/2
         *        u0 <- u0/2 mod y
         *        v0 <- v0/2 mod x
         *
         *  - Otherwise, if b is even, then:
         *        b <- b/2
         *        u1 <- u1/2 mod y
         *        v1 <- v1/2 mod x
         *
         *  - Otherwise, if a > b, then:
         *        a <- (a-b)/2
         *        u0 <- (u0-u1)/2 mod y
         *        v0 <- (v0-v1)/2 mod x
         *
         *  - Otherwise:
         *        b <- (b-a)/2
         *        u1 <- (u1-u0)/2 mod y
         *        v1 <- (v1-v0)/2 mod y
         *
         * We can show that the operations above preserve the invariants:
         *
         *  - If a is even, then u0 and v0 are either both even or both
         *    odd (since a = x*u0 - y*v0, and x and y are both odd).
         *    If u0 and v0 are both even, then (u0,v0) <- (u0/2,v0/2).
         *    Otherwise, (u0,v0) <- ((u0+y)/2,(v0+x)/2). Either way,
         *    the a = x*u0 - y*v0 invariant is preserved.
         *
         *  - The same holds for the case where b is even.
         *
         *  - If a and b are odd, and a > b, then:
         *
         *      a-b = x*(u0-u1) - y*(v0-v1)
         *
         *    In that situation, if u0 < u1, then x*(u0-u1) < 0, but
         *    a-b > 0; therefore, it must be that v0 < v1, and the
         *    first part of the update is: (u0,v0) <- (u0-u1+y,v0-v1+x),
         *    which preserves the invariants. Otherwise, if u0 > u1,
         *    then u0-u1 >= 1, thus x*(u0-u1) >= x. But a <= x and
         *    b >= 0, hence a-b <= x. It follows that, in that case,
         *    v0-v1 >= 0. The first part of the update is then:
         *    (u0,v0) <- (u0-u1,v0-v1), which again preserves the
         *    invariants.
         *
         *    Either way, once the subtraction is done, the new value of
         *    a, which is the difference of two odd values, is even,
         *    and the remaining of this step is a subcase of the
         *    first algorithm case (i.e. when a is even).
         *
         *  - If a and b are odd, and b > a, then the a similar
         *    argument holds.
         *
         * The values a and b start at x and y, respectively. Since x
         * and y are odd, their GCD is odd, and it is easily seen that
         * all steps conserve the GCD (GCD(a-b,b) = GCD(a, b);
         * GCD(a/2,b) = GCD(a,b) if GCD(a,b) is odd). Moreover, either a
         * or b is reduced by at least one bit at each iteration, so
         * the algorithm necessarily converges on the case a = b, at
         * which point the common value is the GCD.
         *
         * In the algorithm expressed above, when a = b, the fourth case
         * applies, and sets b = 0. Since a contains the GCD of x and y,
         * which are both odd, a must be odd, and subsequent iterations
         * (if any) will simply divide b by 2 repeatedly, which has no
         * consequence. Thus, the algorithm can run for more iterations
         * than necessary; the final GCD will be in a, and the (u,v)
         * coefficients will be (u0,v0).
         *
         *
         * The presentation above is bit-by-bit. It can be sped up by
         * noticing that all decisions are taken based on the low bits
         * and high bits of a and b. We can extract the two top words
         * and low word of each of a and b, and compute reduction
         * parameters pa, pb, qa and qb such that the new values for
         * a and b are:
         *    a' = (a*pa + b*pb) / (2^31)
         *    b' = (a*qa + b*qb) / (2^31)
         * the two divisions being exact. The coefficients are obtained
         * just from the extracted words, and may be slightly off, requiring
         * an optional correction: if a' < 0, then we replace pa with -pa
         * and pb with -pb. Each such step will reduce the total length
         * (sum of lengths of a and b) by at least 30 bits at each
         * iteration.
    // int u0, u1, v0, v1, a, b;
    int x0i, y0i
    int num, rc
    var j: Int64
    if (len == 0) {
        return 0
    }
    // * u0 and v0 are the u and v result buffers; the four other
         * values (u1, v1, a and b) are taken from tmp[].
    // u0 = u;
    v0 = v
    u1 = tmp
    v1 = u1 + len
    a = v1 + len
    b = a + len
    // * We'll need the Montgomery reduction coefficients.
    // x0i = modp_ninv31(srcx[x]);
    y0i = modp_ninv31(srcy[y])
    // * Initialize a, b, u0, u1, v0 and v1.
         *  a = x   u0 = 1   v0 = 0
         *  b = y   u1 = y   v1 = x-1
         * Note that x is odd, so computing x-1 is easy.
    // memcpy(a, x, len * sizeof *x);
    // memcpy(b, y, len * sizeof *y);
    // u0[0] = 1;
    // memset(u0 + 1, 0, (len - 1) * sizeof *u0);
    // memset(v0, 0, len * sizeof *v0);
    // eof *x);        System.arraycopy(srcx, x, srctmp, a, len);eof *y);        System.arraycopy(srcy, y, srctmp, b, len);[0] = 1;        srcu[u0] = 1;of *u0);of *v0);        srcv[v0] = 0;        for (int i = 1; i < len; i++)        {
            srcu[u0 + i] = 0;
            srcv[v0 + i] = 0;
        }
    // memcpy(u1, y, len * sizeof *u1);
    // memcpy(v1, x, len * sizeof *v1);
    // v1[0] --;
    // * Each input operand may be as large as 31*len bits, and we
         * reduce the total length by at least 30 bits at each iteration.
    of *u1);        Array::copyOf(srcy,  len);of *v1);        Array::copyOf(srcx,  len);1[0] --;        srctmp[v1]--;       */        for (num = 62 * len + 30; num >= 30; num -= 30)        {
            int c0, c1;
            int a0, a1, b0, b1;
            long a_hi, b_hi;
            int a_lo, b_lo;
            long pa, pb, qa, qb;
            int i;
            int r;

            /*
             * Extract the top words of a and b. If j is the highest
             * index >= 1 such that a[j] != 0 or b[j] != 0, then we
             * want (a[j] << 31) + a[j-1] and (b[j] << 31) + b[j-1].
             * If a and b are down to one word each, then we use
             * a[0] and b[0].
             */
            c0 = -1;
            c1 = -1;
            a0 = 0;
            a1 = 0;
            b0 = 0;
            b1 = 0;
            j = len;
            while (j-- > 0)
            {
                int aw, bw;

                aw = srctmp[a + j];
                bw = srctmp[b + j];
                a0 ^= (a0 ^ aw) & c0;
                a1 ^= (a1 ^ aw) & c1;
                b0 ^= (b0 ^ bw) & c0;
                b1 ^= (b1 ^ bw) & c1;
                c1 = c0;
                c0 &= (((aw | bw) + 0x7FFFFFFF) >>> 31) - 1;
            }

            /*
             * If c1 = 0, then we grabbed two words for a and b.
             * If c1 != 0 but c0 = 0, then we grabbed one word. It
             * is not possible that c1 != 0 and c0 != 0, because that
             * would mean that both integers are zero.
             */
            a1 |= a0 & c1;
            a0 &= ~c1;
            b1 |= b0 & c1;
            b0 &= ~c1;
            a_hi = (toUnsignedLong(a0) << 31) + toUnsignedLong(a1);
            b_hi = (toUnsignedLong(b0) << 31) + toUnsignedLong(b1);
            a_lo = srctmp[a];
            b_lo = srctmp[b];

            /*
             * Compute reduction factors:
             *
             *   a' = a*pa + b*pb
             *   b' = a*qa + b*qb
             *
             * such that a' and b' are both multiple of 2^31, but are
             * only marginally larger than a and b.
             */
            pa = 1;
            pb = 0;
            qa = 0;
            qb = 1;
            for (i = 0; i < 31; i++)
            {
                /*
                 * At each iteration:
                 *
                 *   a <- (a-b)/2 if: a is odd, b is odd, a_hi > b_hi
                 *   b <- (b-a)/2 if: a is odd, b is odd, a_hi <= b_hi
                 *   a <- a/2 if: a is even
                 *   b <- b/2 if: a is odd, b is even
                 *
                 * We multiply a_lo and b_lo by 2 at each
                 * iteration, thus a division by 2 really is a
                 * non-multiplication by 2.
                 */
                int rt, oa, ob, cAB, cBA, cA;
                long rz;

                /*
                 * rt = 1 if a_hi > b_hi, 0 otherwise.
                 */
                rz = b_hi - a_hi;
                rt = (int)((rz ^ ((a_hi ^ b_hi)
                    & (a_hi ^ rz))) >>> 63);

                /*
                 * cAB = 1 if b must be subtracted from a
                 * cBA = 1 if a must be subtracted from b
                 * cA = 1 if a must be divided by 2
                 *
                 * Rules:
                 *
                 *   cAB and cBA cannot both be 1.
                 *   If a is not divided by 2, b is.
                 */
                oa = (a_lo >> i) & 1;
                ob = (b_lo >> i) & 1;
                cAB = oa & ob & rt;
                cBA = oa & ob & ~rt;
                cA = cAB | (oa ^ 1);

                /*
                 * Conditional subtractions.
                 */
                a_lo -= b_lo & -cAB;
                a_hi -= b_hi & -toUnsignedLong(cAB);
                pa -= qa & -(long)cAB;
                pb -= qb & -(long)cAB;
                b_lo -= a_lo & -cBA;
                b_hi -= a_hi & -toUnsignedLong(cBA);
                qa -= pa & -(long)cBA;
                qb -= pb & -(long)cBA;

                /*
                 * Shifting.
                 */
                a_lo += a_lo & (cA - 1);
                pa += pa & ((long)cA - 1);
                pb += pb & ((long)cA - 1);
                a_hi ^= (a_hi ^ (a_hi >> 1)) & -toUnsignedLong(cA);
                b_lo += b_lo & -cA;
                qa += qa & -(long)cA;
                qb += qb & -(long)cA;
                b_hi ^= (b_hi ^ (b_hi >> 1)) & (toUnsignedLong(cA) - 1);
            }

            /*
             * Apply the computed parameters to our values. We
             * may have to correct pa and pb depending on the
             * returned value of zint_co_reduce() (when a and/or b
             * had to be negated).
             */
            r = zint_co_reduce(srctmp, a, srctmp, b, len, pa, pb, qa, qb);
            pa -= (pa + pa) & -(long)(r & 1);
            pb -= (pb + pb) & -(long)(r & 1);
            qa -= (qa + qa) & -(long)(r >>> 1);
            qb -= (qb + qb) & -(long)(r >>> 1);
            zint_co_reduce_mod(srcu, u0, srctmp, u1, srcy, y, len, y0i, pa, pb, qa, qb);
            zint_co_reduce_mod(srcv, v0, srctmp, v1, srcx, x, len, x0i, pa, pb, qa, qb);
        }
    // * At that point, array a[] should contain the GCD, and the
         * results (u,v) should already be set. We check that the GCD
         * is indeed 1. We also check that the two operands x and y
         * are odd.
    // rc = srctmp[a] ^ 1;        for (j = 1; j < len; j++)        {
            rc |= srctmp[a + j];
        }
    return ((1 - ((rc | -rc) >>> 31)) & srcx[x] & srcy[y])
    }

    static public func zint_add_scaled_mul_small(srcx: Array<Int64>, x: Int64, xlen: Int64, srcy: Array<Int64>, y: Int64, ylen: Int64, k: Int64, sch: Int64, scl: Int64) {
    var u: Int64
    int ysign, tw
    var cc: Int64
    if (ylen == 0) {
        return
    }
    ysign = -(srcy[y + ylen - 1] >>> 30) >>> 1
    tw = 0
    cc = 0
    while (u < xlen) {
        var v: Int64
        int wy, wys, ccu
        var z: Int64
        // * Get the next word of y (scaled).
        // v = u - sch;
        (if(wy = v < ylen) { srcy[y + v] } else { ysign })
        wys = ((wy << scl) & 0x7FFFFFFF) | tw
        tw = wy >>> (31 - scl)
        // * The expression below does not overflow.
        // z = (toUnsignedLong(wys) * (long)k + toUnsignedLong(srcx[x + u]) + cc);
        srcx[x + u] = (int)z & 0x7FFFFFFF
        // * Right-shifting the signed value z would yield
             * implementation-defined results (arithmetic shift is
             * not guaranteed). However, we can cast to unsigned,
             * and get the next carry as an unsigned word. We can
             * then convert it back to signed by using the guaranteed
             * fact that 'int32_t' uses two's complement with no
             * trap representation or padding bit, and with a layout
             * compatible with that of 'uint32_t'.
        // ccu = (int)(z >>> 31);
        cc = ccu
        u++
    }
    }

    static public func zint_sub_scaled(srcx: Array<Int64>, x: Int64, xlen: Int64, srcy: Array<Int64>, y: Int64, ylen: Int64, sch: Int64, scl: Int64) {
    var u: Int64
    int ysign, tw
    var cc: Int64
    if (ylen == 0) {
        return
    }
    ysign = -(srcy[y + ylen - 1] >>> 30) >>> 1
    tw = 0
    cc = 0
    while (u < xlen) {
        var v: Int64
        int w, wy, wys
        // * Get the next word of y (scaled).
        // v = u - sch;
        (if(wy = v < ylen) { srcy[y + v] } else { ysign })
        wys = ((wy << scl) & 0x7FFFFFFF) | tw
        tw = wy >>> (31 - scl)
        w = srcx[x + u] - wys - cc
        srcx[x + u] = w & 0x7FFFFFFF
        cc = w >>> 31
        u++
    }
    }

    static public func zint_one_to_plain(srcx: Array<Int64>, x: Int64): Int64 {
    var w: Int64
    w = srcx[x]
    w |= (w & 0x40000000) << 1
    return w
    }

    static public func poly_big_to_fp(srcd: Array<Float64>, doff: Int64, srcf: Array<Int64>, f: Int64, flen: Int64, fstride: Int64, logn: Int64) {
    int n, u
    n = mkn(logn)
    if (flen == 0)        {
            for (u = 0; u < n; u++) {
        srcd[doff + u] = FPREngine.fpr_zero;
            }
            return
    }
    while (u < n) {
        var v: Int64
        int neg, cc, xm
        double x, fsc
        // * Get sign of the integer; if it is negative, then we
             * will load its absolute value instead, and negate the
             * result.
        // neg = -(srcf[f + flen - 1] >>> 30);
        xm = neg >>> 1
        cc = neg & 1
        x = FPREngine.fpr_zero
        fsc = FPREngine.fpr_one
        while (v < flen) {
            let w: Int64 = (srcf[f + v] ^ xm) + cc
            cc = w >>> 31
            w &= 0x7FFFFFFF
            w -= (w << 1) & neg
            x += w * fsc
            v++, fsc *= FPREngine.fpr_ptwo31
        }
        srcd[doff + u] = x
        u++, f += fstride
    }
    }

    static public func poly_big_to_small(srcd: Array<Int8>, d: Int64, srcs: Array<Int64>, s: Int64, lim: Int64, logn: Int64): Int64 {
    int n, u
    n = mkn(logn)
    while (u < n) {
        var z: Int64
        z = zint_one_to_plain(srcs, s + u)
        if (z < -lim || z > lim) {
            return 0
        }
        srcd[d + u] = (byte)z
        u++
    }
    return 1
    }

    static public func poly_sub_scaled(srcF: Array<Int64>, F: Int64, Flen: Int64, Fstride: Int64, srcf: Array<Int64>, f: Int64, flen: Int64, fstride: Int64, srck: Array<Int64>, sch: Int64, scl: Int64, logn: Int64) {
    int n, u
    n = mkn(logn)
    while (u < n) {
        var kf: Int64
        var v: Int64
        var x: Int64
        var y: Int64
        kf = -srck[u]
        x = F + u * Fstride
        y = f
        while (v < n) {
            zint_add_scaled_mul_small(srcF,                    x, Flen, srcf, y, flen, kf, sch, scl)
            if (u + v == n - 1) {
                x = F;
                    kf = -kf
            }
            else                {
                    x += Fstride;
                }
            y += fstride
            v++
        }
        u++
    }
    }

    static public func poly_sub_scaled_ntt(srcF: Array<Int64>, F: Int64, Flen: Int64, Fstride: Int64, srcf: Array<Int64>, f: Int64, flen: Int64, fstride: Int64, srck: Array<Int64>, sch: Int64, scl: Int64, logn: Int64, srctmp: Array<Int64>, tmp: Int64) {
    int gm, igm, fk, t1, x
    var y: Int64
    int n, u, tlen
    //        FalconSmallPrime[] primes;
    n = mkn(logn)
    tlen = flen + 1
    gm = tmp
    igm = gm + mkn(logn)
    fk = igm + mkn(logn)
    t1 = fk + n * tlen
    //        primes = this.primes.PRIMES;
    // * Compute k*f in fk[], in RNS notation.
    // for (u = 0; u < tlen; u++)        {
            int p, p0i, R2, Rx;
            int v;

            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);
            Rx = modp_Rx(flen, p, p0i, R2);
            modp_mkgm2(srctmp, gm, srctmp, igm, logn, FalconSmallPrimeList.PRIMES[u].g, p, p0i);

            for (v = 0; v < n; v++)
            {
                srctmp[t1 + v] = modp_set(srck[v], p);
            }
            modp_NTT2(srctmp, t1, srctmp, gm, logn, p, p0i);
            for (v = 0, y = f, x = fk + u;
                 v < n; v++, y += fstride, x += tlen)
            {
                srctmp[x] = zint_mod_small_signed(srcf, y, flen, p, p0i, R2, Rx);
            }
            modp_NTT2_ext(srctmp, fk + u, tlen, srctmp, gm, logn, p, p0i);
            for (v = 0, x = fk + u; v < n; v++, x += tlen)
            {
                srctmp[x] = modp_montymul(
                    modp_montymul(srctmp[t1 + v], srctmp[x], p, p0i), R2, p, p0i);
            }
            modp_iNTT2_ext(srctmp, fk + u, tlen, srctmp, igm, logn, p, p0i);
        }
    // * Rebuild k*f.
    // zint_rebuild_CRT(srctmp, fk, tlen, tlen, n, 1, srctmp, t1);
    // * Subtract k*f, scaled, from F.
    // for (u = 0, x = F, y = fk; u < n; u++, x += Fstride, y += tlen)        {
            zint_sub_scaled(srcF, x, Flen, srctmp, y, tlen, sch, scl);
        }
    }

    static public func get_rng_u64(rng: SHAKEDigest, tmp8: Array<Int8>): Int64 {
    rng.doOutput(tmp8, 0, 8)
    return Pack.littleEndianToLong(tmp8, 0)
    }

    static public func mkgauss(rng: SHAKEDigest, logn: Int64, rngBuf8: Array<Int8>): Int64 {
    int u, g
    var val: Int64
    g = 1 << (10 - logn)
    val = 0
    while (u < g) {
        // 
        // Each iteration generates one value with the             * Gaussian distribution for N = 1024.             *             * We use two random 64-bit values. First value             * decides on whether the generated value is 0, and,             * if not, the sign of the value. Second random 64-bit             * word is used to generate the non-zero value.             *             * For constant-time code we have to read the complete             * table. This has negligible cost, compared with the             * remainder of the keygen process (solving the NTRU             * equation).             */            long r;
        int f, v, k, neg
        // * First value:
             *  - flag 'neg' is randomly selected to be 0 or 1.
             *  - flag 'f' is set to 1 if the generated value is zero,
             *    or set to 0 otherwise.
        // r = get_rng_u64(rng, rngBuf8);
        neg = (int)(r >>> 63)
        r &= ~(1L << 63)
        f = (int)((r - gauss_1024_12289[0]) >>> 63)
        // * We produce a new random 63-bit integer r, and go over
             * the array, starting at index 1. We store in v the
             * index of the first array element which is not greater
             * than r, unless the flag f was already 1.
        // v = 0;
        r = get_rng_u64(rng, rngBuf8)
        r &= ~(1L << 63)
        while (k < gauss_1024_12289.size) {
            var t: Int64
            t = (int)((r - gauss_1024_12289[k]) >>> 63) ^ 1
            v |= k & -(t & (f ^ 1))
            f |= t
            k++
        }
        // * We apply the sign ('neg' flag). If the value is zero,
             * the sign has no effect.
        // v = (v ^ -neg) + neg;
        // * Generated value is added to val.
        // val += v;
        u++
    }
    return val
    }

    static public func poly_small_sqnorm(srcf: Array<Int8>, logn: Int64): Int64 {
    int n, u
    int s, ng
    n = mkn(logn)
    s = 0
    ng = 0
    while (u < n) {
        var z: Int64
        z = srcf[u]
        s += (z * z)
        ng |= s
        u++
    }
    return s | -(ng >>> 31)
    }

    static public func poly_small_to_fp(srcx: Array<Float64>, x: Int64, srcf: Array<Int8>, logn: Int64) {
    int n, u
    n = mkn(logn)
    while (u < n) {
        srcx[x + u] = srcf[u]
        u++
    }
    }

    static public func make_fg_step(srcdata: Array<Int64>, data: Int64, logn: Int64, depth: Int64, in_ntt: Int64, out_ntt: Int64) {
    int n, hn, u
    int slen, tlen
    int fd, gd, fs, gs, gm, igm, t1
    //FalconSmallPrime[] primes;
    primes
    n = 1 << logn
    hn = n >> 1
    slen = MAX_BL_SMALL[depth]
    tlen = MAX_BL_SMALL[depth + 1]
    //primes = FalconSmallPrimeList.PRIMES;
    .PRIMES
    // * Prepare room for the result.
    // fd = data;
    gd = fd + hn * tlen
    fs = gd + hn * tlen
    gs = fs + n * slen
    gm = gs + n * slen
    igm = gm + n
    t1 = igm + n
    //        memmove(fs, data, 2 * n * slen * sizeof *data);
    Array::copyOf(srcdata,  2 * n * slen)
    // * First slen words: we use the input values directly, and apply
         * inverse NTT as we go.
    // for (u = 0; u < slen; u++)        {
            int p, p0i, R2;
            int v;
            int x;

            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);
            modp_mkgm2(srcdata, gm, srcdata, igm, logn, FalconSmallPrimeList.PRIMES[u].g, p, p0i);

            for (v = 0, x = fs + u; v < n; v++, x += slen)
            {
                srcdata[t1 + v] = srcdata[x];
            }
            if (in_ntt == 0)
            {
                modp_NTT2(srcdata, t1, srcdata, gm, logn, p, p0i);
            }
            for (v = 0, x = fd + u; v < hn; v++, x += tlen)
            {
                int w0, w1;

                w0 = srcdata[t1 + (v << 1)];
                w1 = srcdata[t1 + (v << 1) + 1];
                srcdata[x] = modp_montymul(
                    modp_montymul(w0, w1, p, p0i), R2, p, p0i);
            }
            if (in_ntt != 0)
            {
                modp_iNTT2_ext(srcdata, fs + u, slen, srcdata, igm, logn, p, p0i);
            }

            for (v = 0, x = gs + u; v < n; v++, x += slen)
            {
                srcdata[t1 + v] = srcdata[x];
            }
            if (in_ntt == 0)
            {
                modp_NTT2(srcdata, t1, srcdata, gm, logn, p, p0i);
            }
            for (v = 0, x = gd + u; v < hn; v++, x += tlen)
            {
                int w0, w1;

                w0 = srcdata[t1 + (v << 1)];
                w1 = srcdata[t1 + (v << 1) + 1];
                srcdata[x] = modp_montymul(
                    modp_montymul(w0, w1, p, p0i), R2, p, p0i);
            }
            if (in_ntt != 0)
            {
                modp_iNTT2_ext(srcdata, gs + u, slen, srcdata, igm, logn, p, p0i);
            }

            if (out_ntt == 0)
            {
                modp_iNTT2_ext(srcdata, fd + u, tlen, srcdata, igm, logn - 1, p, p0i);
                modp_iNTT2_ext(srcdata, gd + u, tlen, srcdata, igm, logn - 1, p, p0i);
            }
        }
    // * Since the fs and gs words have been de-NTTized, we can use the
         * CRT to rebuild the values.
    // zint_rebuild_CRT(srcdata, fs, slen, slen, n, 1, srcdata, gm);
    zint_rebuild_CRT(srcdata, gs, slen, slen, n, 1, srcdata, gm)
    // * Remaining words: use modular reductions to extract the values.
    // for (u = slen; u < tlen; u++)        {
            int p, p0i, R2, Rx;
            int v;
            int x;

            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);
            Rx = modp_Rx(slen, p, p0i, R2);
            modp_mkgm2(srcdata, gm, srcdata, igm, logn, FalconSmallPrimeList.PRIMES[u].g, p, p0i);
            for (v = 0, x = fs; v < n; v++, x += slen)
            {
                srcdata[t1 + v] = zint_mod_small_signed(srcdata, x, slen, p, p0i, R2, Rx);
            }
            modp_NTT2(srcdata, t1, srcdata, gm, logn, p, p0i);
            for (v = 0, x = fd + u; v < hn; v++, x += tlen)
            {
                int w0, w1;

                w0 = srcdata[t1 + (v << 1)];
                w1 = srcdata[t1 + (v << 1) + 1];
                srcdata[x] = modp_montymul(
                    modp_montymul(w0, w1, p, p0i), R2, p, p0i);
            }
            for (v = 0, x = gs; v < n; v++, x += slen)
            {
                srcdata[t1 + v] = zint_mod_small_signed(srcdata, x, slen, p, p0i, R2, Rx);
            }
            modp_NTT2(srcdata, t1, srcdata, gm, logn, p, p0i);
            for (v = 0, x = gd + u; v < hn; v++, x += tlen)
            {
                int w0, w1;

                w0 = srcdata[t1 + (v << 1)];
                w1 = srcdata[t1 + (v << 1) + 1];
                srcdata[x] = modp_montymul(
                    modp_montymul(w0, w1, p, p0i), R2, p, p0i);
            }

            if (out_ntt == 0)
            {
                modp_iNTT2_ext(srcdata, fd + u, tlen, srcdata, igm, logn - 1, p, p0i);
                modp_iNTT2_ext(srcdata, gd + u, tlen, srcdata, igm, logn - 1, p, p0i);
            }
        }
    }

    static public func make_fg(srcdata: Array<Int64>, data: Int64, srcf: Array<Int8>, srcg: Array<Int8>, logn: Int64, depth: Int64, out_ntt: Int64) {
    int n, u
    int ft, gt, p0
    var d: Int64
    n = mkn(logn)
    ft = data
    gt = ft + n
    p0 = FalconSmallPrimeList.PRIMES[0].p
    while (u < n) {
        srcdata[ft + u] = modp_set(srcf[u], p0)
        srcdata[gt + u] = modp_set(srcg[u], p0)
        u++
    }
    if (depth == 0 && out_ntt != 0)        {
            int gm, igm;
            int p, p0i;

            p = FalconSmallPrimeList.PRIMES[0].p;
            p0i = modp_ninv31(p);
            gm = gt + n;
            igm = gm + n;
            modp_mkgm2(srcdata, gm, srcdata, igm, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i);
            modp_NTT2(srcdata, ft, srcdata, gm, logn, p, p0i);
            modp_NTT2(srcdata, gt, srcdata, gm, logn, p, p0i) {
        ;
            return
    }
    while (d < depth) {
        (if(make_fg_step(srcdata, data, logn - d, d,                d != 0) { 1 } else { (if(0, ((d + 1) < depth || out_ntt != 0)) { 1 } else { 0) }) })
        d++
    }
    }

    static public func solve_NTRU_deepest(logn_top: Int64, srcf: Array<Int8>, srcg: Array<Int8>, srctmp: Array<Int64>): Int64 {
    var len: Int64
    int Fp, Gp, fp, gp, t1, q
    //FalconSmallPrime[] primes;
    primes
    len = MAX_BL_SMALL[logn_top]
    //primes = this.primes.PRIMES;
    .PRIMES
    Fp = 0
    Gp = Fp + len
    fp = Gp + len
    gp = fp + len
    t1 = gp + len
    make_fg(srctmp, fp, srcf, srcg, logn_top, logn_top, 0)
    // * We use the CRT to rebuild the resultants as big integers.
         * There are two such big integers. The resultants are always
         * nonnegative.
    // zint_rebuild_CRT(srctmp, fp, len, len, 2, 0, srctmp, t1);
    // * Apply the binary GCD. The zint_bezout() function works only
         * if both inputs are odd.
         *
         * We can test on the result and return 0 because that would
         * imply failure of the NTRU solving equation, and the (f,g)
         * values will be abandoned in that case.
    // if (zint_bezout(srctmp, Gp, srctmp, Fp, srctmp, fp, srctmp, gp, len, srctmp, t1) == 0)        {
            return 0;
        }
    // * Multiply the two values by the target value q. Values must
         * fit in the destination arrays.
         * We can again test on the returned words: a non-zero output
         * of zint_mul_small() means that we exceeded our array
         * capacity, and that implies failure and rejection of (f,g).
    // q = 12289;
    if (zint_mul_small(srctmp, Fp, len, q) != 0            || zint_mul_small(srctmp, Gp, len, q) != 0) {
        return 0
    }
    return 1
    }

    static public func solve_NTRU_intermediate(logn_top: Int64, srcf: Array<Int8>, srcg: Array<Int8>, depth: Int64, srctmp: Array<Int64>, fprBuf: Array<Float64>, kBuf: Array<Int64>): Int64 {
    // * In this function, 'logn' is the log2 of the degree for
         * this step. If N = 2^logn, then:
         *  - the F and G values already in fk->tmp (from the deeper
         *    levels) have degree N/2;
         *  - this function should return F and G of degree N.
    // int logn;
    int n, hn, slen, dlen, llen, rlen, FGlen, u
    int Fd, Gd, Ft, Gt, ft, gt, t1
    // rt1..rt5 are offsets into the caller-supplied fprBuf scratch,
    // so the recursion does not re-allocate these doubles per call.
    // rt1..rt4 are size n; rt5 is size n/2.
    scratch,er call.ize n/2.        int rt1, rt2, rt3, rt4, rt5
    int scale_fg, minbl_fg, maxbl_fg, maxbl_FG, scale_k
    int x, y
    // k is the caller-supplied kBuf scratch (size n).
    //FalconSmallPrime[] primes;
    // * slen = size for our input f and g; also size of the reduced
         *        F and G we return (degree N)
         *
         * dlen = size of the F and G obtained from the deeper level
         *        (degree N/2 or N/3)
         *
         * llen = size for intermediary F and G before reduction (degree N)
         *
         * We build our non-reduced F and G as two independent halves each,
         * of degree N/2 (F = F0 + X*F1, G = G0 + X*G1).
    //primes = this.primes.PRIMES;
    // * Fd and Gd are the F and G from the deeper level.
    // * Compute the input f and g for this level. Note that we get f
         * and g in RNS + NTT representation.
    // * Move the newly computed f and g to make room for our candidate
         * F and G (unreduced).
    //        memmove(t1, ft, 2 * n * slen * sizeof *ft);
    // * Move Fd and Gd _after_ f and g.
    //        memmove(t1, Fd, 2 * hn * dlen * sizeof *Fd);
    // * We reduce Fd and Gd modulo all the small primes we will need,
         * and store the values in Ft and Gt (only n/2 values in each).
    size n).        int[] k; primes;        logn = logn_top - depth;        n = 1 << logn;        hn = n >> 1;        */        slen = MAX_BL_SMALL[depth];        dlen = MAX_BL_SMALL[depth + 1];        llen = MAX_BL_LARGE[depth];.PRIMES;        */        Fd = 0;        Gd = Fd + dlen * hn;        */        ft = Gd + dlen * hn;        make_fg(srctmp, ft, srcf, srcg, logn_top, depth, 1);        */        Ft = 0;        Gt = Ft + n * llen;        t1 = Gt + n * llen;        int tmp = n * slen;        Array::copyOf(srctmp,  tmp + tmp);        ft = t1;        gt = ft + tmp;        t1 = gt + tmp;        */        tmp = hn * dlen;        Array::copyOf(srctmp,  tmp + tmp);        Fd = t1;        Gd = Fd + tmp;        */        for (u = 0
    u < llen
    u++)        {
            int p, p0i, R2, Rx;
            int v;
            int xs, ys, xd, yd;

            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);
            Rx = modp_Rx(dlen, p, p0i, R2);
            for (v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u;
                 v < hn;
                 v++, xs += dlen, ys += dlen, xd += llen, yd += llen)
            {
                srctmp[xd] = zint_mod_small_signed(srctmp, xs, dlen, p, p0i, R2, Rx);
                srctmp[yd] = zint_mod_small_signed(srctmp, ys, dlen, p, p0i, R2, Rx);
            }
        }
    // * We do not need Fd and Gd after that point.
    // * Compute our F and G modulo sufficiently many small primes.
    // */        for (u = 0;
    u < llen
    u++)        {
            int p, p0i, R2;
            int gm, igm, fx, gx, Fp, Gp;
            int v;

            /*
             * All computations are done modulo p.
             */
            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);

            /*
             * If we processed slen words, then f and g have been
             * de-NTTized, and are in RNS; we can rebuild them.
             */
            if (u == slen)
            {
                zint_rebuild_CRT(srctmp, ft, slen, slen, n, 1, srctmp, t1);
                zint_rebuild_CRT(srctmp, gt, slen, slen, n, 1, srctmp, t1);
            }

            gm = t1;
            igm = gm + n;
            fx = igm + n;
            gx = fx + n;

            modp_mkgm2(srctmp, gm, srctmp, igm, logn, FalconSmallPrimeList.PRIMES[u].g, p, p0i);

            if (u < slen)
            {
                for (v = 0, x = ft + u, y = gt + u;
                     v < n; v++, x += slen, y += slen)
                {
                    srctmp[fx + v] = srctmp[x];
                    srctmp[gx + v] = srctmp[y];
                }
                modp_iNTT2_ext(srctmp, ft + u, slen, srctmp, igm, logn, p, p0i);
                modp_iNTT2_ext(srctmp, gt + u, slen, srctmp, igm, logn, p, p0i);
            }
            else
            {
                int Rx;

                Rx = modp_Rx(slen, p, p0i, R2);
                for (v = 0, x = ft, y = gt;
                     v < n; v++, x += slen, y += slen)
                {
                    srctmp[fx + v] = zint_mod_small_signed(srctmp, x, slen,
                        p, p0i, R2, Rx);
                    srctmp[gx + v] = zint_mod_small_signed(srctmp, y, slen,
                        p, p0i, R2, Rx);
                }
                modp_NTT2(srctmp, fx, srctmp, gm, logn, p, p0i);
                modp_NTT2(srctmp, gx, srctmp, gm, logn, p, p0i);
            }

            /*
             * Get F' and G' modulo p and in NTT representation
             * (they have degree n/2). These values were computed in
             * a previous step, and stored in Ft and Gt.
             */
            Fp = gx + n;
            Gp = Fp + hn;
            for (v = 0, x = Ft + u, y = Gt + u;
                 v < hn; v++, x += llen, y += llen)
            {
                srctmp[Fp + v] = srctmp[x];
                srctmp[Gp + v] = srctmp[y];
            }
            modp_NTT2(srctmp, Fp, srctmp, gm, logn - 1, p, p0i);
            modp_NTT2(srctmp, Gp, srctmp, gm, logn - 1, p, p0i);

            /*
             * Compute our F and G modulo p.
             *
             * General case:
             *
             *   we divide degree by d = 2 or 3
             *   f'(x^d) = N(f)(x^d) = f * adj(f)
             *   g'(x^d) = N(g)(x^d) = g * adj(g)
             *   f'*G' - g'*F' = q
             *   F = F'(x^d) * adj(g)
             *   G = G'(x^d) * adj(f)
             *
             * We compute things in the NTT. We group roots of phi
             * such that all roots x in a group share the same x^d.
             * If the roots in a group are x_1, x_2... x_d, then:
             *
             *   N(f)(x_1^d) = f(x_1)*f(x_2)*...*f(x_d)
             *
             * Thus, we have:
             *
             *   G(x_1) = f(x_2)*f(x_3)*...*f(x_d)*G'(x_1^d)
             *   G(x_2) = f(x_1)*f(x_3)*...*f(x_d)*G'(x_1^d)
             *   ...
             *   G(x_d) = f(x_1)*f(x_2)*...*f(x_{d-1})*G'(x_1^d)
             *
             * In all cases, we can thus compute F and G in NTT
             * representation by a few simple multiplications.
             * Moreover, in our chosen NTT representation, roots
             * from the same group are consecutive in RAM.
             */
            for (v = 0, x = Ft + u, y = Gt + u; v < hn;
                 v++, x += (llen << 1), y += (llen << 1))
            {
                int ftA, ftB, gtA, gtB;
                int mFp, mGp;

                ftA = srctmp[fx + (v << 1)];
                ftB = srctmp[fx + (v << 1) + 1];
                gtA = srctmp[gx + (v << 1)];
                gtB = srctmp[gx + (v << 1) + 1];
                mFp = modp_montymul(srctmp[Fp + v], R2, p, p0i);
                mGp = modp_montymul(srctmp[Gp + v], R2, p, p0i);
                srctmp[x] = modp_montymul(gtB, mFp, p, p0i);
                srctmp[x + llen] = modp_montymul(gtA, mFp, p, p0i);
                srctmp[y] = modp_montymul(ftB, mGp, p, p0i);
                srctmp[y + llen] = modp_montymul(ftA, mGp, p, p0i);
            }
            modp_iNTT2_ext(srctmp, Ft + u, llen, srctmp, igm, logn, p, p0i);
            modp_iNTT2_ext(srctmp, Gt + u, llen, srctmp, igm, logn, p, p0i);
        }

        /*
         * Rebuild F and G with the CRT.
         */
        zint_rebuild_CRT(srctmp, Ft, llen, llen, n, 1, srctmp, t1);
        zint_rebuild_CRT(srctmp, Gt, llen, llen, n, 1, srctmp, t1);

        /*
         * At that point, Ft, Gt, ft and gt are consecutive in RAM (in that
         * order).
         */

        /*
         * Apply Babai reduction to bring back F and G to size slen.
         *
         * We use the FFT to compute successive approximations of the
         * reduction coefficient. We first isolate the top bits of
         * the coefficients of f and g, and convert them to floating
         * point; with the FFT, we compute adj(f), adj(g), and
         * 1/(f*adj(f)+g*adj(g)).
         *
         * Then, we repeatedly apply the following:
         *
         *   - Get the top bits of the coefficients of F and G into
         *     floating point, and use the FFT to compute:
         *        (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g))
         *
         *   - Convert back that value into normal representation, and
         *     round it to the nearest integers, yielding a polynomial k.
         *     Proper scaling is applied to f, g, F and G so that the
         *     coefficients fit on 32 bits (signed).
         *
         *   - Subtract k*f from F and k*g from G.
         *
         * Under normal conditions, this process reduces the size of F
         * and G by some bits at each iteration. For constant-time
         * operation, we do not want to measure the actual length of
         * F and G; instead, we do the following:
         *
         *   - f and g are converted to floating-point, with some scaling
         *     if necessary to keep values in the representable range.
         *
         *   - For each iteration, we _assume_ a maximum size for F and G,
         *     and use the values at that size. If we overreach, then
         *     we get zeros, which is harmless: the resulting coefficients
         *     of k will be 0 and the value won't be reduced.
         *
         *   - We conservatively assume that F and G will be reduced by
         *     at least 25 bits at each iteration.
         *
         * Even when reaching the bottom of the reduction, reduction
         * coefficient will remain low. If it goes out-of-range, then
         * something wrong occurred and the whole NTRU solving fails.
         */

        /*
         * Memory layout:
         *  - We need to compute and keep adj(f), adj(g), and
         *    1/(f*adj(f)+g*adj(g)) (sizes N, N and N/2 fp numbers,
         *    respectively).
         *  - At each iteration we need two extra fp buffer (N fp values),
         *    and produce a k (N 32-bit words). k will be shared with one
         *    of the fp buffers.
         *  - To compute k*f and k*g efficiently (with the NTT), we need
         *    some extra room; we reuse the space of the temporary buffers.
         *
         * Arrays of 'fpr' are obtained from the temporary array itself.
         * We ensure that the base is at a properly aligned offset (the
         * source array tmp[] is supposed to be already aligned).
         */
        // Carve the 5 FFT regions out of the persistent fprBuf scratch.
        // rt1..rt4 each occupy n doubles; rt5 occupies n/2 doubles.
        rt1 = 0;
        rt2 = rt1 + n;
        rt3 = rt2 + n;
        rt4 = rt3 + n;
        rt5 = rt4 + n;
        k = kBuf;

        /*
         * Get f and g into rt3 and rt4 as floating-point approximations.
         *
         * We need to "scale down" the floating-point representation of
         * coefficients when they are too big. We want to keep the value
         * below 2^310 or so. Thus, when values are larger than 10 words,
         * we consider only the top 10 words. Array lengths have been
         * computed so that average maximum length will fall in the
         * middle or the upper half of these top 10 words.
         */
        rlen = min(slen, 10);
        poly_big_to_fp(fprBuf, rt3, srctmp, ft + slen - rlen, rlen, slen, logn);
        poly_big_to_fp(fprBuf, rt4, srctmp, gt + slen - rlen, rlen, slen, logn);

        /*
         * Values in rt3 and rt4 are downscaled by 2^(scale_fg).
         */
        scale_fg = 31 * (slen - rlen);

        /*
         * Estimated boundaries for the maximum size (in bits) of the
         * coefficients of (f,g). We use the measured average, and
         * allow for a deviation of at most six times the standard
         * deviation.
         */
        minbl_fg = bitlength_avg[depth] - 6 * bitlength_std[depth];
        maxbl_fg = bitlength_avg[depth] + 6 * bitlength_std[depth];

        /*
         * Compute 1/(f*adj(f)+g*adj(g)) in rt5. We also keep adj(f)
         * and adj(g) in rt3 and rt4, respectively.
         */
        FalconFFT.FFT(fprBuf, rt3, logn);
        FalconFFT.FFT(fprBuf, rt4, logn);
        FalconFFT.poly_invnorm2_fft(fprBuf, rt5, fprBuf, rt3, fprBuf, rt4, logn);
        FalconFFT.poly_adj_fft(fprBuf, rt3, logn);
        FalconFFT.poly_adj_fft(fprBuf, rt4, logn);

        /*
         * Reduce F and G repeatedly.
         *
         * The expected maximum bit length of coefficients of F and G
         * is kept in maxbl_FG, with the corresponding word length in
         * FGlen.
         */
        FGlen = llen;
        maxbl_FG = 31 * llen;

        /*
         * Each reduction operation computes the reduction polynomial
         * "k". We need that polynomial to have coefficients that fit
         * on 32-bit signed integers, with some scaling; thus, we use
         * a descending sequence of scaling values, down to zero.
         *
         * The size of the coefficients of k is (roughly) the difference
         * between the size of the coefficients of (F,G) and the size
         * of the coefficients of (f,g). Thus, the maximum size of the
         * coefficients of k is, at the start, maxbl_FG - minbl_fg;
         * this is our starting scale value for k.
         *
         * We need to estimate the size of (F,G) during the execution of
         * the algorithm; we are allowed some overestimation but not too
         * much (poly_big_to_fp() uses a 310-bit window). Generally
         * speaking, after applying a reduction with k scaled to
         * scale_k, the size of (F,G) will be size(f,g) + scale_k + dd,
         * where 'dd' is a few bits to account for the fact that the
         * reduction is never perfect (intuitively, dd is on the order
         * of sqrt(N), so at most 5 bits; we here allow for 10 extra
         * bits).
         *
         * The size of (f,g) is not known exactly, but maxbl_fg is an
         * upper bound.
         */
        scale_k = maxbl_FG - minbl_fg;

        for (; ; )
        {
            int scale_FG, dc, new_maxbl_FG;
            int scl, sch;
            double pdc, pt;

            /*
             * Convert current F and G into floating-point. We apply
             * scaling if the current length is more than 10 words.
             */
            rlen = min(FGlen, 10);
            scale_FG = 31 * (FGlen - rlen);
            poly_big_to_fp(fprBuf, rt1, srctmp, Ft + FGlen - rlen, rlen, llen, logn);
            poly_big_to_fp(fprBuf, rt2, srctmp, Gt + FGlen - rlen, rlen, llen, logn);

            /*
             * Compute (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)) in rt2.
             */
            FalconFFT.FFT(fprBuf, rt1, logn);
            FalconFFT.FFT(fprBuf, rt2, logn);
            FalconFFT.poly_mul_fft(fprBuf, rt1, fprBuf, rt3, logn);
            FalconFFT.poly_mul_fft(fprBuf, rt2, fprBuf, rt4, logn);
            FalconFFT.poly_add(fprBuf, rt2, fprBuf, rt1, logn);
            FalconFFT.poly_mul_autoadj_fft(fprBuf, rt2, fprBuf, rt5, logn);
            FalconFFT.iFFT(fprBuf, rt2, logn);

            /*
             * (f,g) are scaled by 'scale_fg', meaning that the
             * numbers in rt3/rt4 should be multiplied by 2^(scale_fg)
             * to have their true mathematical value.
             *
             * (F,G) are similarly scaled by 'scale_FG'. Therefore,
             * the value we computed in rt2 is scaled by
             * 'scale_FG-scale_fg'.
             *
             * We want that value to be scaled by 'scale_k', hence we
             * apply a corrective scaling. After scaling, the values
             * should fit in -2^31-1..+2^31-1.
             */
            dc = scale_k - scale_FG + scale_fg;

            /*
             * We will need to multiply values by 2^(-dc). The value
             * 'dc' is not secret, so we can compute 2^(-dc) with a
             * non-constant-time process.
             * (We could use ldexp(), but we prefer to avoid any
             * dependency on libm. When using FP emulation, we could
             * use our fpr_ldexp(), which is constant-time.)
             */
            if (dc < 0)
            {
                dc = -dc;
                pt = FPREngine.fpr_two;
            }
            else
            {
                pt = FPREngine.fpr_onehalf;
            }
            pdc = FPREngine.fpr_one;
            while (dc != 0)
            {
                if ((dc & 1) != 0)
                {
                    pdc = pdc * pt;
                }
                dc >>= 1;
                pt *= pt;
            }

            for (u = 0; u < n; u++)
            {
                double xv = fprBuf[rt2 + u] * pdc;

                /*
                 * Sometimes the values can be out-of-bounds if
                 * the algorithm fails; we must not call
                 * fpr_rint() (and cast to int32_t) if the value
                 * is not in-bounds. Note that the test does not
                 * break constant-time discipline, since any
                 * failure here implies that we discard the current
                 * secret key (f,g).
                 */
                if (FPREngine.fpr_mtwo31m1 >= xv
                    || xv >= FPREngine.fpr_ptwo31m1)
                {
                    return 0;
                }
                k[u] = (int)FPREngine.fpr_rint(xv);
            }

            /*
             * Values in k[] are integers. They really are scaled
             * down by maxbl_FG - minbl_fg bits.
             *
             * If we are at low depth, then we use the NTT to
             * compute k*f and k*g.
             */
            sch = (scale_k / 31);
            scl = (scale_k % 31);
            if (depth <= DEPTH_INT_FG)
            {
                poly_sub_scaled_ntt(srctmp, Ft, FGlen, llen, srctmp, ft, slen, slen,
                    k, sch, scl, logn, srctmp, t1);
                poly_sub_scaled_ntt(srctmp, Gt, FGlen, llen, srctmp, gt, slen, slen,
                    k, sch, scl, logn, srctmp, t1);
            }
            else
            {
                poly_sub_scaled(srctmp, Ft, FGlen, llen, srctmp, ft, slen, slen,
                    k, sch, scl, logn);
                poly_sub_scaled(srctmp, Gt, FGlen, llen, srctmp, gt, slen, slen,
                    k, sch, scl, logn);
            }

            /*
             * We compute the new maximum size of (F,G), assuming that
             * (f,g) has _maximal_ length (i.e. that reduction is
             * "late" instead of "early". We also adjust FGlen
             * accordingly.
             */
            new_maxbl_FG = scale_k + maxbl_fg + 10;
            if (new_maxbl_FG < maxbl_FG)
            {
                maxbl_FG = new_maxbl_FG;
                if (FGlen * 31 >= maxbl_FG + 31)
                {
                    FGlen--;
                }
            }

            /*
             * We suppose that scaling down achieves a reduction by
             * at least 25 bits per iteration. We stop when we have
             * done the loop with an unscaled k.
             */
            if (scale_k <= 0)
            {
                break;
            }
            scale_k -= 25;
            if (scale_k < 0)
            {
                scale_k = 0;
            }
        }

        /*
         * If (F,G) length was lowered below 'slen', then we must take
         * care to re-extend the sign.
         */
        if (FGlen < slen)
        {
            for (u = 0; u < n; u++, Ft += llen, Gt += llen)
            {
                int v;
                int sw;

                sw = -(srctmp[Ft + FGlen - 1] >>> 30) >>> 1;
                for (v = FGlen; v < slen; v++)
                {
                    srctmp[Ft + v] = sw;
                }
                sw = -(srctmp[Gt + FGlen - 1] >>> 30) >>> 1;
                for (v = FGlen; v < slen; v++)
                {
                    srctmp[Gt + v] = sw;
                }
            }
        }

        /*
         * Compress encoding of all values to 'slen' words (this is the
         * expected output format).
         */
        for (u = 0, x = 0, y = 0;
             u < (n << 1); u++, x += slen, y += llen)
        {
//            memmove(x, y, slen * sizeof *y);
            Array::copyOf(srctmp,  slen);
        }
        return 1
    }

    static public func solve_NTRU_binary_depth1(logn_top: Int64, srcf: Array<Int8>, srcg: Array<Int8>, srctmp: Array<Int64>, fprBuf: Array<Float64>): Int64 {
    // * The first half of this function is a copy of the corresponding
         * part in solve_NTRU_intermediate(), for the reconstruction of
         * the unreduced F and G. The second half (Babai reduction) is
         * done differently, because the unreduced F and G fit in 53 bits
         * of precision, allowing a much simpler process with lower RAM
         * usage.
    // int depth, logn;
    int n_top, n, hn, slen, dlen, llen, u
    int Fd, Gd, Ft, Gt, ft, gt, t1
    // rt1..rt6 are offsets into the caller-supplied fprBuf scratch.
    // rt1..rt5 are size n; rt6 is size n/2.
    scratch.ize n/2.        int rt1, rt2, rt3, rt4, rt5, rt6
    int x, y
    depth = 1
    n_top = 1 << logn_top
    logn = logn_top - depth
    n = 1 << logn
    hn = n >> 1
    // * Equations are:
         *
         *   f' = f0^2 - X^2*f1^2
         *   g' = g0^2 - X^2*g1^2
         *   F' and G' are a solution to f'G' - g'F' = q (from deeper levels)
         *   F = F'*(g0 - X*g1)
         *   G = G'*(f0 - X*f1)
         *
         * f0, f1, g0, g1, f', g', F' and G' are all "compressed" to
         * degree N/2 (their odd-indexed coefficients are all zero).
    // * slen = size for our input f and g; also size of the reduced
         *        F and G we return (degree N)
         *
         * dlen = size of the F and G obtained from the deeper level
         *        (degree N/2)
         *
         * llen = size for intermediary F and G before reduction (degree N)
         *
         * We build our non-reduced F and G as two independent halves each,
         * of degree N/2 (F = F0 + X*F1, G = G0 + X*G1).
    // */        slen = MAX_BL_SMALL[depth];
    dlen = MAX_BL_SMALL[depth + 1]
    llen = MAX_BL_LARGE[depth]
    // * Fd and Gd are the F and G from the deeper level. Ft and Gt
         * are the destination arrays for the unreduced F and G.
    // Fd = 0;
    Gd = Fd + dlen * hn
    Ft = Gd + dlen * hn
    Gt = Ft + llen * n
    // * We reduce Fd and Gd modulo all the small primes we will need,
         * and store the values in Ft and Gt.
    // for (u = 0; u < llen; u++)        {
            int p, p0i, R2, Rx;
            int v;
            int xs, ys, xd, yd;

            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);
            Rx = modp_Rx(dlen, p, p0i, R2);
            for (v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u;
                 v < hn;
                 v++, xs += dlen, ys += dlen, xd += llen, yd += llen)
            {
                srctmp[xd] = zint_mod_small_signed(srctmp, xs, dlen, p, p0i, R2, Rx);
                srctmp[yd] = zint_mod_small_signed(srctmp, ys, dlen, p, p0i, R2, Rx);
            }
        }
    // * Now Fd and Gd are not needed anymore; we can squeeze them out.
    //        memmove(tmp, Ft, llen * n * sizeof(uint32_t));
    // System.arraycopy(srctmp, Ft, srctmp, 0, llen * n);
    Ft = 0
    //        memmove(Ft + llen * n, Gt, llen * n * sizeof(uint32_t));
    Array::copyOf(srctmp,  llen * n)
    Gt = Ft + llen * n
    ft = Gt + llen * n
    gt = ft + slen * n
    t1 = gt + slen * n
    // * Compute our F and G modulo sufficiently many small primes.
    // for (u = 0; u < llen; u++)        {
            int p, p0i, R2;
            int gm, igm, fx, gx, Fp, Gp;
            int e;
            int v;

            /*
             * All computations are done modulo p.
             */
            p = FalconSmallPrimeList.PRIMES[u].p;
            p0i = modp_ninv31(p);
            R2 = modp_R2(p, p0i);

            /*
             * We recompute things from the source f and g, of full
             * degree. However, we will need only the n first elements
             * of the inverse NTT table (igm); the call to modp_mkgm()
             * below will fill n_top elements in igm[] (thus overflowing
             * into fx[]) but later code will overwrite these extra
             * elements.
             */
            gm = t1;
            igm = gm + n_top;
            fx = igm + n;
            gx = fx + n_top;
            modp_mkgm2(srctmp, gm, srctmp, igm, logn_top, FalconSmallPrimeList.PRIMES[u].g, p, p0i);

            /*
             * Set ft and gt to f and g modulo p, respectively.
             */
            for (v = 0; v < n_top; v++)
            {
                srctmp[fx + v] = modp_set(srcf[v], p);
                srctmp[gx + v] = modp_set(srcg[v], p);
            }

            /*
             * Convert to NTT and compute our f and g.
             */
            modp_NTT2(srctmp, fx, srctmp, gm, logn_top, p, p0i);
            modp_NTT2(srctmp, gx, srctmp, gm, logn_top, p, p0i);
            for (e = logn_top; e > logn; e--)
            {
                modp_poly_rec_res(srctmp, fx, e, p, p0i, R2);
                modp_poly_rec_res(srctmp, gx, e, p, p0i, R2);
            }

            /*
             * From that point onward, we only need tables for
             * degree n, so we can save some space.
             */
//            if (depth > 0)
//            { /* always true */
//                memmove(gm + n, igm, n * sizeof *igm);
            System.arraycopy(srctmp, igm, srctmp, gm + n, n);
            igm = gm + n;
//                memmove(igm + n, fx, n * sizeof *ft);
            System.arraycopy(srctmp, fx, srctmp, igm + n, n);
            fx = igm + n;
//                memmove(fx + n, gx, n * sizeof *gt);
            System.arraycopy(srctmp, gx, srctmp, fx + n, n);
            gx = fx + n;
//            }

            /*
             * Get F' and G' modulo p and in NTT representation
             * (they have degree n/2). These values were computed
             * in a previous step, and stored in Ft and Gt.
             */
            Fp = gx + n;
            Gp = Fp + hn;
            for (v = 0, x = Ft + u, y = Gt + u;
                 v < hn; v++, x += llen, y += llen)
            {
                srctmp[Fp + v] = srctmp[x];
                srctmp[Gp + v] = srctmp[y];
            }
            modp_NTT2(srctmp, Fp, srctmp, gm, logn - 1, p, p0i);
            modp_NTT2(srctmp, Gp, srctmp, gm, logn - 1, p, p0i);

            /*
             * Compute our F and G modulo p.
             *
             * Equations are:
             *
             *   f'(x^2) = N(f)(x^2) = f * adj(f)
             *   g'(x^2) = N(g)(x^2) = g * adj(g)
             *
             *   f'*G' - g'*F' = q
             *
             *   F = F'(x^2) * adj(g)
             *   G = G'(x^2) * adj(f)
             *
             * The NTT representation of f is f(w) for all w which
             * are roots of phi. In the binary case, as well as in
             * the ternary case for all depth except the deepest,
             * these roots can be grouped in pairs (w,-w), and we
             * then have:
             *
             *   f(w) = adj(f)(-w)
             *   f(-w) = adj(f)(w)
             *
             * and w^2 is then a root for phi at the half-degree.
             *
             * At the deepest level in the ternary case, this still
             * holds, in the following sense: the roots of x^2-x+1
             * are (w,-w^2) (for w^3 = -1, and w != -1), and we
             * have:
             *
             *   f(w) = adj(f)(-w^2)
             *   f(-w^2) = adj(f)(w)
             *
             * In all case, we can thus compute F and G in NTT
             * representation by a few simple multiplications.
             * Moreover, the two roots for each pair are consecutive
             * in our bit-reversal encoding.
             */
            for (v = 0, x = Ft + u, y = Gt + u;
                 v < hn; v++, x += (llen << 1), y += (llen << 1))
            {
                int ftA, ftB, gtA, gtB;
                int mFp, mGp;

                ftA = srctmp[fx + (v << 1)];
                ftB = srctmp[fx + (v << 1) + 1];
                gtA = srctmp[gx + (v << 1)];
                gtB = srctmp[gx + (v << 1) + 1];
                mFp = modp_montymul(srctmp[Fp + v], R2, p, p0i);
                mGp = modp_montymul(srctmp[Gp + v], R2, p, p0i);
                srctmp[x] = modp_montymul(gtB, mFp, p, p0i);
                srctmp[x + llen] = modp_montymul(gtA, mFp, p, p0i);
                srctmp[y] = modp_montymul(ftB, mGp, p, p0i);
                srctmp[y + llen] = modp_montymul(ftA, mGp, p, p0i);
            }
            modp_iNTT2_ext(srctmp, Ft + u, llen, srctmp, igm, logn, p, p0i);
            modp_iNTT2_ext(srctmp, Gt + u, llen, srctmp, igm, logn, p, p0i);

            /*
             * Also save ft and gt (only up to size slen).
             */
            if (u < slen)
            {
                modp_iNTT2(srctmp, fx, srctmp, igm, logn, p, p0i);
                modp_iNTT2(srctmp, gx, srctmp, igm, logn, p, p0i);
                for (v = 0, x = ft + u, y = gt + u;
                     v < n; v++, x += slen, y += slen)
                {
                    srctmp[x] = srctmp[fx + v];
                    srctmp[y] = srctmp[gx + v];
                }
            }
        }
    // * Rebuild f, g, F and G with the CRT. Note that the elements of F
         * and G are consecutive, and thus can be rebuilt in a single
         * loop; similarly, the elements of f and g are consecutive.
    // zint_rebuild_CRT(srctmp, Ft, llen, llen, n << 1, 1, srctmp, t1);
    zint_rebuild_CRT(srctmp, ft, slen, slen, n << 1, 1, srctmp, t1)
    // * Here starts the Babai reduction, specialized for depth = 1.
         *
         * Candidates F and G (from Ft and Gt), and base f and g (ft and gt),
         * are converted to floating point. There is no scaling, and a
         * single pass is sufficient.
    // * Carve rt1..rt6 from the persistent fprBuf scratch.
         * rt1..rt5 each size n; rt6 size n/2.
    // */        rt1 = 0;
    rt2 = rt1 + n
    rt3 = rt2 + n
    rt4 = rt3 + n
    rt5 = rt4 + n
    rt6 = rt5 + n
    // * Convert F and G into floating point (rt1 and rt2).
    // poly_big_to_fp(fprBuf, rt1, srctmp, Ft, llen, llen, logn);
    poly_big_to_fp(fprBuf, rt2, srctmp, Gt, llen, llen, logn)
    // * Integer representation of F and G is no longer needed, we
         * can remove it.
    //        memmove(tmp, ft, 2 * slen * n * sizeof *ft);
    // System.arraycopy(srctmp, ft, srctmp, 0, 2 * slen * n);
    ft = 0
    gt = ft + slen * n
    // * Convert f and g into floating point (rt3 and rt4).
    // poly_big_to_fp(fprBuf, rt3, srctmp, ft, slen, slen, logn);
    poly_big_to_fp(fprBuf, rt4, srctmp, gt, slen, slen, logn)
    // * We now have:
         *   rt1 = F
         *   rt2 = G
         *   rt3 = f
         *   rt4 = g
         * in that order in RAM. We convert all of them to FFT.
    // FalconFFT.FFT(fprBuf, rt1, logn);
    FalconFFT.FFT(fprBuf, rt2, logn)
    FalconFFT.FFT(fprBuf, rt3, logn)
    FalconFFT.FFT(fprBuf, rt4, logn)
    // * Compute:
         *   rt5 = F*adj(f) + G*adj(g)
         *   rt6 = 1 / (f*adj(f) + g*adj(g))
         * (Note that rt6 is half-length.)
    // FalconFFT.poly_add_muladj_fft(fprBuf, rt5, fprBuf, rt1, fprBuf, rt2, fprBuf, rt3, fprBuf, rt4, logn);
    FalconFFT.poly_invnorm2_fft(fprBuf, rt6, fprBuf, rt3, fprBuf, rt4, logn)
    // * Compute:
         *   rt5 = (F*adj(f)+G*adj(g)) / (f*adj(f)+g*adj(g))
    // FalconFFT.poly_mul_autoadj_fft(fprBuf, rt5, fprBuf, rt6, logn);
    // * Compute k as the rounded version of rt5. Check that none of
         * the values is larger than 2^63-1 (in absolute value)
         * because that would make the fpr_rint() do something undefined;
         * note that any out-of-bounds value here implies a failure and
         * (f,g) will be discarded, so we can make a simple test.
    // FalconFFT.iFFT(fprBuf, rt5, logn);
    while (u < n) {
        var z: Float64
        z = fprBuf[rt5 + u]
        if (z >= FPREngine.fpr_ptwo63m1 || FPREngine.fpr_mtwo63m1 >= z) {
            return 0
        }
        fprBuf[rt5 + u] = FPREngine.fpr_rint(z)
        u++
    }
    FalconFFT.FFT(fprBuf, rt5, logn)
    // * Subtract k*f from F, and k*g from G.
    // FalconFFT.poly_mul_fft(fprBuf, rt3, fprBuf, rt5, logn);
    FalconFFT.poly_mul_fft(fprBuf, rt4, fprBuf, rt5, logn)
    FalconFFT.poly_sub(fprBuf, rt1, fprBuf, rt3, logn)
    FalconFFT.poly_sub(fprBuf, rt2, fprBuf, rt4, logn)
    FalconFFT.iFFT(fprBuf, rt1, logn)
    FalconFFT.iFFT(fprBuf, rt2, logn)
    // * Convert back F and G to integers, and return.
    // Gt = Ft + n;
    while (u < n) {
        srctmp[Ft + u] = (int)FPREngine.fpr_rint(fprBuf[rt1 + u])
        srctmp[Gt + u] = (int)FPREngine.fpr_rint(fprBuf[rt2 + u])
        u++
    }
    return 1
    }

    static public func solve_NTRU_binary_depth0(logn: Int64, srcf: Array<Int8>, srcg: Array<Int8>, srctmp: Array<Int64>, fprBuf: Array<Float64>): Int64 {
    int n, hn, u
    int p, p0i, R2
    int Fp, Gp, t1, t2, t3, t4, t5
    int gm, igm, ft, gt
    int rt1, rt2, rt3
    n = 1 << logn
    hn = n >> 1
    // * Equations are:
         *
         *   f' = f0^2 - X^2*f1^2
         *   g' = g0^2 - X^2*g1^2
         *   F' and G' are a solution to f'G' - g'F' = q (from deeper levels)
         *   F = F'*(g0 - X*g1)
         *   G = G'*(f0 - X*f1)
         *
         * f0, f1, g0, g1, f', g', F' and G' are all "compressed" to
         * degree N/2 (their odd-indexed coefficients are all zero).
         *
         * Everything should fit in 31-bit integers, hence we can just use
         * the first small prime p = 2147473409.
    // p = FalconSmallPrimeList.PRIMES[0].p;
    p0i = modp_ninv31(p)
    R2 = modp_R2(p, p0i)
    Fp = 0
    Gp = Fp + hn
    ft = Gp + hn
    gt = ft + n
    gm = gt + n
    igm = gm + n
    modp_mkgm2(srctmp, gm, srctmp, igm, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i)
    // * Convert F' anf G' in NTT representation.
    // for (u = 0; u < hn; u++)        {
            srctmp[Fp + u] = modp_set(zint_one_to_plain(srctmp, Fp + u), p);
            srctmp[Gp + u] = modp_set(zint_one_to_plain(srctmp, Gp + u), p);
        }
    modp_NTT2(srctmp, Fp, srctmp, gm, logn - 1, p, p0i)
    modp_NTT2(srctmp, Gp, srctmp, gm, logn - 1, p, p0i)
    // * Load f and g and convert them to NTT representation.
    // for (u = 0; u < n; u++)        {
            srctmp[ft + u] = modp_set(srcf[u], p);
            srctmp[gt + u] = modp_set(srcg[u], p);
        }
    modp_NTT2(srctmp, ft, srctmp, gm, logn, p, p0i)
    modp_NTT2(srctmp, gt, srctmp, gm, logn, p, p0i)
    // * Build the unreduced F,G in ft and gt.
    // for (u = 0; u < n; u += 2)        {
            int ftA, ftB, gtA, gtB;
            int mFp, mGp;

            ftA = srctmp[ft + u];
            ftB = srctmp[ft + u + 1];
            gtA = srctmp[gt + u];
            gtB = srctmp[gt + u + 1];
            mFp = modp_montymul(srctmp[Fp + (u >> 1)], R2, p, p0i);
            mGp = modp_montymul(srctmp[Gp + (u >> 1)], R2, p, p0i);
            srctmp[ft + u] = modp_montymul(gtB, mFp, p, p0i);
            srctmp[ft + u + 1] = modp_montymul(gtA, mFp, p, p0i);
            srctmp[gt + u] = modp_montymul(ftB, mGp, p, p0i);
            srctmp[gt + u + 1] = modp_montymul(ftA, mGp, p, p0i);
        }
    modp_iNTT2(srctmp, ft, srctmp, igm, logn, p, p0i)
    modp_iNTT2(srctmp, gt, srctmp, igm, logn, p, p0i)
    Gp = Fp + n
    t1 = Gp + n
    //        memmove(Fp, ft, 2 * n * sizeof *ft);
    Array::copyOf(srctmp,  2 * n)
    // * We now need to apply the Babai reduction. At that point,
         * we have F and G in two n-word arrays.
         *
         * We can compute F*adj(f)+G*adj(g) and f*adj(f)+g*adj(g)
         * modulo p, using the NTT. We still move memory around in
         * order to save RAM.
    // t2 = t1 + n;
    t3 = t2 + n
    t4 = t3 + n
    t5 = t4 + n
    // * Compute the NTT tables in t1 and t2. We do not keep t2
         * (we'll recompute it later on).
    // modp_mkgm2(srctmp, t1, srctmp, t2, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i);
    // * Convert F and G to NTT.
    // modp_NTT2(srctmp, Fp, srctmp, t1, logn, p, p0i);
    modp_NTT2(srctmp, Gp, srctmp, t1, logn, p, p0i)
    // * Load f and adj(f) in t4 and t5, and convert them to NTT
         * representation.
    // srctmp[t4] = srctmp[t5] = modp_set(srcf[0], p);
    while (u < n) {
        srctmp[t4 + u] = modp_set(srcf[u], p)
        srctmp[t5 + n - u] = modp_set(-srcf[u], p)
        u++
    }
    modp_NTT2(srctmp, t4, srctmp, t1, logn, p, p0i)
    modp_NTT2(srctmp, t5, srctmp, t1, logn, p, p0i)
    // * Compute F*adj(f) in t2, and f*adj(f) in t3.
    // for (u = 0; u < n; u++)        {
            int w;

            w = modp_montymul(srctmp[t5 + u], R2, p, p0i);
            srctmp[t2 + u] = modp_montymul(w, srctmp[Fp + u], p, p0i);
            srctmp[t3 + u] = modp_montymul(w, srctmp[t4 + u], p, p0i);
        }
    // * Load g and adj(g) in t4 and t5, and convert them to NTT
         * representation.
    // srctmp[t4] = srctmp[t5] = modp_set(srcg[0], p);
    while (u < n) {
        srctmp[t4 + u] = modp_set(srcg[u], p)
        srctmp[t5 + n - u] = modp_set(-srcg[u], p)
        u++
    }
    modp_NTT2(srctmp, t4, srctmp, t1, logn, p, p0i)
    modp_NTT2(srctmp, t5, srctmp, t1, logn, p, p0i)
    // * Add G*adj(g) to t2, and g*adj(g) to t3.
    // for (u = 0; u < n; u++)        {
            int w;

            w = modp_montymul(srctmp[t5 + u], R2, p, p0i);
            srctmp[t2 + u] = modp_add(srctmp[t2 + u],
                modp_montymul(w, srctmp[Gp + u], p, p0i), p);
            srctmp[t3 + u] = modp_add(srctmp[t3 + u],
                modp_montymul(w, srctmp[t4 + u], p, p0i), p);
        }
    // * Convert back t2 and t3 to normal representation (normalized
         * around 0), and then
         * move them to t1 and t2. We first need to recompute the
         * inverse table for NTT.
    // modp_mkgm2(srctmp, t1, srctmp, t4, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i);
    modp_iNTT2(srctmp, t2, srctmp, t4, logn, p, p0i)
    modp_iNTT2(srctmp, t3, srctmp, t4, logn, p, p0i)
    // TODO fix binary_depth0 -> t1 value is wrong
    while (u < n) {
        srctmp[t1 + u] = modp_norm(srctmp[t2 + u], p)
        srctmp[t2 + u] = modp_norm(srctmp[t3 + u], p)
        u++
    }
    // * At that point, array contents are:
         *
         *   F (NTT representation) (Fp)
         *   G (NTT representation) (Gp)
         *   F*adj(f)+G*adj(g) (t1)
         *   f*adj(f)+g*adj(g) (t2)
         *
         * We want to divide t1 by t2. The result is not integral; it
         * must be rounded. We thus need to use the FFT.
    // * Get f*adj(f)+g*adj(g) in FFT representation. Since this
         * polynomial is auto-adjoint, all its coordinates in FFT
         * representation are actually real, so we can truncate off
         * the imaginary parts.
    // rt1..rt3 are offsets into the caller-supplied fprBuf scratch.
    // fprBuf is sized in keygen() to at least 3*n (in fact 5*n) doubles.
    // */scratch.doubles.        rt1 = 0;
    rt2 = rt1 + n
    rt3 = rt2 + n
    while (u < n) {
        fprBuf[rt3 + u] = srctmp[t2 + u]
        u++
    }
    FalconFFT.FFT(fprBuf, rt3, logn)
    Array::copyOf(fprBuf,  hn)
    // * Convert F*adj(f)+G*adj(g) in FFT representation.
    // rt3 = rt2 + hn;
    while (u < n) {
        fprBuf[rt3 + u] = srctmp[t1 + u]
        u++
    }
    FalconFFT.FFT(fprBuf, rt3, logn)
    // * Compute (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)) and get
         * its rounded normal representation in t1.
    // FalconFFT.poly_div_autoadj_fft(fprBuf, rt3, fprBuf, rt2, logn);
    FalconFFT.iFFT(fprBuf, rt3, logn)
    while (u < n) {
        srctmp[t1 + u] = modp_set((int)FPREngine.fpr_rint(fprBuf[rt3 + u]), p)
        u++
    }
    // * RAM contents are now:
         *
         *   F (NTT representation) (Fp)
         *   G (NTT representation) (Gp)
         *   k (t1)
         *
         * We want to compute F-k*f, and G-k*g.
    // t2 = t1 + n;
    t3 = t2 + n
    t4 = t3 + n
    t5 = t4 + n
    modp_mkgm2(srctmp, t2, srctmp, t3, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i)
    while (u < n) {
        srctmp[t4 + u] = modp_set(srcf[u], p)
        srctmp[t5 + u] = modp_set(srcg[u], p)
        u++
    }
    modp_NTT2(srctmp, t1, srctmp, t2, logn, p, p0i)
    modp_NTT2(srctmp, t4, srctmp, t2, logn, p, p0i)
    modp_NTT2(srctmp, t5, srctmp, t2, logn, p, p0i)
    while (u < n) {
        var kw: Int64
        kw = modp_montymul(srctmp[t1 + u], R2, p, p0i)
        srctmp[Fp + u] = modp_sub(srctmp[Fp + u],                modp_montymul(kw, srctmp[t4 + u], p, p0i), p)
        srctmp[Gp + u] = modp_sub(srctmp[Gp + u],                modp_montymul(kw, srctmp[t5 + u], p, p0i), p)
        u++
    }
    modp_iNTT2(srctmp, Fp, srctmp, t3, logn, p, p0i)
    modp_iNTT2(srctmp, Gp, srctmp, t3, logn, p, p0i)
    while (u < n) {
        srctmp[Fp + u] = modp_norm(srctmp[Fp + u], p)
        srctmp[Gp + u] = modp_norm(srctmp[Gp + u], p)
        u++
    }
    return 1
    }

    static public func solve_NTRU(logn: Int64, srcF: Array<Int8>, srcG: Array<//byte>, srcf: Array<Int8>, srcg: Array<Int8>, lim: Int64, srctmp: Array<Int64>, fprBuf: Array<Float64>, kBuf: Array<Int64>): Int64 {
    int n, u
    int ft, gt, Ft, Gt, gm
    int p, p0i, r
    let G: Int64 = 0
    n = mkn(logn)
    if (solve_NTRU_deepest(logn, srcf, srcg, srctmp) == 0) {
        return 0
    }
    // * For logn <= 2, we need to use solve_NTRU_intermediate()
         * directly, because coefficients are a bit too large and
         * do not fit the hypotheses in solve_NTRU_binary_depth0().
    // if (logn <= 2)        {
            int depth;

            depth = logn;
            while (depth-- > 0)
            {
                if (solve_NTRU_intermediate(logn, srcf, srcg, depth, srctmp, fprBuf, kBuf) == 0)
                {
                    return 0;
                }
            }
        }
    else        {
            int depth = logn;
            while (depth-- > 2)
            {
                if (solve_NTRU_intermediate(logn, srcf, srcg, depth, srctmp, fprBuf, kBuf) == 0)
                {
                    return 0;
                }
            }
            if (solve_NTRU_binary_depth1(logn, srcf, srcg, srctmp, fprBuf) == 0)
            {
                return 0;
            }
            if (solve_NTRU_binary_depth0(logn, srcf, srcg, srctmp, fprBuf) == 0)
            {
                return 0;
            }
        }
    // * If no buffer has been provided for G, use a temporary one.
    //        if (srcG == null)
    //        {
    //            G = 0;
    //            srcG = new byte[n];
    //        }
    // byte[] srcG = new byte[n];
    // * Final F and G are in fk->tmp, one word per coefficient
         * (signed value over 31 bits).
    // if (poly_big_to_small(srcF, 0, srctmp, 0, lim, logn) == 0            || poly_big_to_small(srcG, G, srctmp, n, lim, logn) == 0)        {
            return 0;
        }
    // * Verify that the NTRU equation is fulfilled. Since all elements
         * have short lengths, verifying modulo a small prime p works, and
         * allows using the NTT.
         *
         * We put Gt[] first in tmp[], and process it first, so that it does
         * not overlap with G[] in case we allocated it ourselves.
    // Gt = 0;
    ft = Gt + n
    gt = ft + n
    Ft = gt + n
    gm = Ft + n
    p = FalconSmallPrimeList.PRIMES[0].p
    p0i = modp_ninv31(p)
    modp_mkgm2(srctmp, gm, srctmp, 0, logn, FalconSmallPrimeList.PRIMES[0].g, p, p0i)
    while (u < n) {
        srctmp[Gt + u] = modp_set(srcG[G + u], p)
        u++
    }
    while (u < n) {
        srctmp[ft + u] = modp_set(srcf[u], p)
        srctmp[gt + u] = modp_set(srcg[u], p)
        srctmp[Ft + u] = modp_set(srcF[u], p)
        u++
    }
    modp_NTT2(srctmp, ft, srctmp, gm, logn, p, p0i)
    modp_NTT2(srctmp, gt, srctmp, gm, logn, p, p0i)
    modp_NTT2(srctmp, Ft, srctmp, gm, logn, p, p0i)
    modp_NTT2(srctmp, Gt, srctmp, gm, logn, p, p0i)
    r = modp_montymul(12289, 1, p, p0i)
    while (u < n) {
        var z: Int64
        z = modp_sub(modp_montymul(srctmp[ft + u], srctmp[Gt + u], p, p0i),                modp_montymul(srctmp[gt + u], srctmp[Ft + u], p, p0i), p)
        if (z != r) {
            return 0
        }
        u++
    }
    return 1
    }

    static public func poly_small_mkgauss(rng: SHAKEDigest, srcf: Array<Int8>, logn: Int64, rngBuf8: Array<Int8>) {
    int n, u
    var mod2: Int64
    n = mkn(logn)
    mod2 = 0
    while (u < n) {
        var s: Int64
        while ()            {
                s = mkgauss(rng, logn, rngBuf8)) {
            , for which there                 * is no real security anyway.                 */                if (s < -127 || s > 127)                {
                    continue;
                }
            // * We need the sum of all coefficients to be 1; otherwise,
                 * the resultant of the polynomial with X^N+1 will be even,
                 * and the binary GCD will fail.
            // if (u == n - 1)                {
                    if ((mod2 ^ (s & 1)) == 0)
                    {
                        continue;
                    }
                }
            else                {
                    mod2 ^= (s & 1);
                }
            srcf[u] = (byte)s
            break
            /*
                 * We need the coefficient to fit within -127..+127;
                 * realistically, this is always the case except for
                 * the very low degrees (N = 2 or 4
        }
        u++
    }
    }

    static public func toUnsignedLong(x: Int64): Int64 {
    return x & 0xffffffffL
    }

}