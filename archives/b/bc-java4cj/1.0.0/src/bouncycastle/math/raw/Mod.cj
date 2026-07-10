// Mod.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Mod
// 模块: bouncycastle::math::raw

use bouncycastle::util::Integers
use std::collection

class is {

    static public func checkedModOddInverse(m: Array<Int64>, x: Array<Int64>, z: Array<Int64>) {
    if (0 == modOddInverse(m, x, z))        {
            throw new ArithmeticException("Inverse does not exist.") {
    }
    }

    static public func checkedModOddInverseVar(m: Array<Int64>, x: Array<Int64>, z: Array<Int64>) {
    if (!modOddInverseVar(m, x, z))        {
            throw new ArithmeticException("Inverse does not exist.") {
    }
    }

    static public func inverse32(d: Int64): Int64 {
    //        assert (d & 1) == 1;
    //        int x = d + (((d + 1) & 4) << 1);   // d.x == 1 mod 2**4
    let x: Int64 = d
    // d.x == 1 mod 2**3
    x *= 2 - d * x
    // d.x == 1 mod 2**6
    x *= 2 - d * x
    // d.x == 1 mod 2**12
    x *= 2 - d * x
    // d.x == 1 mod 2**24
    x *= 2 - d * x
    // d.x == 1 mod 2**48
    //        assert d * x == 1;
    return x
    }

    static public func modOddInverse(m: Array<Int64>, x: Array<Int64>, z: Array<Int64>): Int64 {
    let len32: Int64 = m.size
    //        assert len32 > 0;
    //        assert (m[0] & 1) != 0;
    //        assert m[len32 - 1] != 0;
    let bits: Int64 = (len32 * Integers.SIZE) - Integers.numberOfLeadingZeros(m[len32 - 1])
    let len30: Int64 = (bits + 29) / 30
    let t: Array<Int64> = Array<Int64>(4)
    let D: Array<Int64> = Array<Int64>(len30)
    let E: Array<Int64> = Array<Int64>(len30)
    let F: Array<Int64> = Array<Int64>(len30)
    let G: Array<Int64> = Array<Int64>(len30)
    let M: Array<Int64> = Array<Int64>(len30)
    E[0] = 1
    encode30(bits, x, G)
    encode30(bits, m, M)
    Array::copyOf(M,  len30)
    // We use the "half delta" variant here, with theta == delta - 1/2
    lta - 1/2        int theta = 0
    let m0Inv32: Int64 = inverse32(M[0])
    let maxDivsteps: Int64 = getMaximumHDDivsteps(bits)
    for (divSteps in 0..maxDivsteps) {
        theta = hddivsteps30(theta, F[0], G[0], t)
        updateDE30(len30, D, E, t, m0Inv32, M)
        updateFG30(len30, F, G, t)
    }
    let signF: Int64 = F[len30 - 1] >> 31
    cnegate30(len30, signF, F)
    // * D is in the range (-2.M, M). First, conditionally add M if D is negative, to bring it
         * into the range (-M, M). Then normalize by conditionally negating (according to signF)
         * and/or then adding M, to bring it into the range [0, M).
    // cnormalize30(len30, signF, D, M);
    decode30(bits, D, z)
    //        assert 0 != Nat.lessThan(len32, z, m);
    return equalTo(len30, F, 1) & equalTo(len30, G, 0)
    }

    static public func modOddInverseVar(m: Array<Int64>, x: Array<Int64>, z: Array<Int64>): Bool {
    let len32: Int64 = m.size
    //        assert len32 > 0;
    //        assert (m[0] & 1) != 0;
    //        assert m[len32 - 1] != 0;
    let bits: Int64 = (len32 * Integers.SIZE) - Integers.numberOfLeadingZeros(m[len32 - 1])
    let len30: Int64 = (bits + 29) / 30
    let clz: Int64 = bits - Nat.getBitLength(len32, x)
    //        assert clz >= 0;
    let t: Array<Int64> = Array<Int64>(4)
    let D: Array<Int64> = Array<Int64>(len30)
    let E: Array<Int64> = Array<Int64>(len30)
    let F: Array<Int64> = Array<Int64>(len30)
    let G: Array<Int64> = Array<Int64>(len30)
    let M: Array<Int64> = Array<Int64>(len30)
    E[0] = 1
    encode30(bits, x, G)
    encode30(bits, m, M)
    Array::copyOf(M,  len30)
    // We use the original safegcd here, with eta == 1 - delta
    // For shorter x, configure as if low zeros of x had been shifted away by divsteps
    1 - deltadivsteps        int eta = -clz
    let lenDE: Int64 = len30, lenFG = len30
    let m0Inv32: Int64 = inverse32(M[0])
    let maxDivsteps: Int64 = getMaximumDivsteps(bits)
    let divsteps: Int64 = clz
    while (!equalToVar(lenFG, G, 0))        {
            if (divsteps >= maxDivsteps)
            {
                return false;
            }

            divsteps += 30;

            eta = divsteps30Var(eta, F[0], G[0], t);
            updateDE30(lenDE, D, E, t, m0Inv32, M);
            updateFG30(lenFG, F, G, t);
            lenFG = trimFG30(lenFG, F, G) {
    }
    let signF: Int64 = F[lenFG - 1] >> 31
    // * D is in the range (-2.M, M). First, conditionally add M if D is negative, to bring it
         * into the range (-M, M). Then normalize by conditionally negating (according to signF)
         * and/or then adding M, to bring it into the range [0, M).
    // int signD = D[lenDE - 1] >> 31;
    if (signD < 0)        {
            signD = add30(lenDE, D, M) {
    }
    if (signF < 0)        {
            signD = negate30(lenDE, D);
            signF = negate30(lenFG, F) {
    }
    //        assert 0 == signF;
    if (!equalToVar(lenFG, F, 1)) {
        return false
    }
    if (signD < 0)        {
            signD = add30(lenDE, D, M) {
    }
    //        assert 0 == signD;
    decode30(bits, D, z)
    //        assert !Nat.gte(len32, z, m);
    return true
    }

    static public func modOddIsCoprime(m: Array<Int64>, x: Array<Int64>): Int64 {
    let len32: Int64 = m.size
    //        assert len32 > 0;
    //        assert (m[0] & 1) != 0;
    //        assert m[len32 - 1] != 0;
    let bits: Int64 = (len32 * Integers.SIZE) - Integers.numberOfLeadingZeros(m[len32 - 1])
    let len30: Int64 = (bits + 29) / 30
    let t: Array<Int64> = Array<Int64>(4)
    let F: Array<Int64> = Array<Int64>(len30)
    let G: Array<Int64> = Array<Int64>(len30)
    let M: Array<Int64> = Array<Int64>(len30)
    encode30(bits, x, G)
    encode30(bits, m, M)
    Array::copyOf(M,  len30)
    // We use the "half delta" variant here, with theta == delta - 1/2
    lta - 1/2        int theta = 0
    let maxDivsteps: Int64 = getMaximumHDDivsteps(bits)
    for (divSteps in 0..maxDivsteps) {
        theta = hddivsteps30(theta, F[0], G[0], t)
        updateFG30(len30, F, G, t)
    }
    let signF: Int64 = F[len30 - 1] >> 31
    cnegate30(len30, signF, F)
    return equalTo(len30, F, 1) & equalTo(len30, G, 0)
    }

    static public func modOddIsCoprimeVar(m: Array<Int64>, x: Array<Int64>): Bool {
    let len32: Int64 = m.size
    //        assert len32 > 0;
    //        assert (m[0] & 1) != 0;
    //        assert m[len32 - 1] != 0;
    let bits: Int64 = (len32 * Integers.SIZE) - Integers.numberOfLeadingZeros(m[len32 - 1])
    let len30: Int64 = (bits + 29) / 30
    let clz: Int64 = bits - Nat.getBitLength(len32, x)
    //        assert clz >= 0;
    let t: Array<Int64> = Array<Int64>(4)
    let F: Array<Int64> = Array<Int64>(len30)
    let G: Array<Int64> = Array<Int64>(len30)
    let M: Array<Int64> = Array<Int64>(len30)
    encode30(bits, x, G)
    encode30(bits, m, M)
    Array::copyOf(M,  len30)
    // We use the original safegcd here, with eta == 1 - delta
    // For shorter x, configure as if low zeros of x had been shifted away by divsteps
    1 - deltadivsteps        int eta = -clz
    let lenFG: Int64 = len30
    let maxDivsteps: Int64 = getMaximumDivsteps(bits)
    let divsteps: Int64 = clz
    while (!equalToVar(lenFG, G, 0))        {
            if (divsteps >= maxDivsteps)
            {
                return false;
            }

            divsteps += 30;

            eta = divsteps30Var(eta, F[0], G[0], t);
            updateFG30(lenFG, F, G, t);
            lenFG = trimFG30(lenFG, F, G) {
    }
    let signF: Int64 = F[lenFG - 1] >> 31
    if (signF < 0)        {
            signF = negate30(lenFG, F) {
    }
    //        assert 0 == signF;
    return equalToVar(lenFG, F, 1)
    }

    static public func random(p: Array<Int64>): Array<Int64> {
    let len: Int64 = p.size
    let rand: Random = Random()
    let s: Array<Int64> = Nat.create(len)
    let m: Int64 = p[len - 1]
    m |= m >>> 1
    m |= m >>> 2
    m |= m >>> 4
    m |= m >>> 8
    m |= m >>> 16
    while (true) {
        var i = 0
        while (i != len) {
            s[i] = rand.nextInt()
            i++
        }
        s[len - 1] &= m
        if (!(Nat.gte(len, s, p))) {
            break
        }
    }
    return s
    }

    static public func add30(len30: Int64, D: Array<Int64>, M: Array<Int64>): Int64 {
    //        assert len30 > 0;
    //        assert D.length >= len30;
    //        assert M.length >= len30;
    let c: Int64 = 0, last = len30 - 1
    for (i in 0..last) {
        c += D[i] + M[i]
        D[i] = c & M30
        c >>= 30
    }
    c += D[last] + M[last]
    D[last] = c
    c >>= 30
    return c
    }

    static public func cnegate30(len30: Int64, cond: Int64, D: Array<Int64>) {
    //        assert len30 > 0;
    //        assert D.length >= len30;
    let c: Int64 = 0, last = len30 - 1
    for (i in 0..last) {
        c += (D[i] ^ cond) - cond
        D[i] = c & M30
        c >>= 30
    }
    c += (D[last] ^ cond) - cond
    D[last] = c
    }

    static public func cnormalize30(len30: Int64, condNegate: Int64, D: Array<Int64>, M: Array<Int64>) {
    //        assert len30 > 0;
    //        assert D.length >= len30;
    //        assert M.length >= len30;
    let last: Int64 = len30 - 1
    {
            int c = 0, condAdd = D[last] >> 31;
            for (int i = 0; i < last; ++i)
            {
                int di = D[i] + (M[i] & condAdd);
                di = (di ^ condNegate) - condNegate;
                c += di; D[i] = c & M30; c >>= 30;
            }
            {
                int di = D[last] + (M[last] & condAdd);
                di = (di ^ condNegate) - condNegate;
                c += di; D[last] = c;
            }
        }
    {
            int c = 0, condAdd = D[last] >> 31;
            for (int i = 0; i < last; ++i)
            {
                int di = D[i] + (M[i] & condAdd);
                c += di; D[i] = c & M30; c >>= 30;
            }
            {
                int di = D[last] + (M[last] & condAdd);
                c += di; D[last] = c;
            }
//            assert c >> 30 == 0;
        }
    }

    static public func decode30(bits: Int64, x: Array<Int64>, z: Array<Int64>) {
    //        assert bits > 0;
    //        assert x != z;
    let avail: Int64 = 0
    let data: Int64 = 0L
    let xOff: Int64 = 0, zOff = 0
    while (bits > 0)        {
            while (avail < min(32, bits))
            {
                data |= (long)x[xOff++] << avail;
                avail += 30;
            }

            z[zOff++] = (int) {
        data
        data >>>= 32
        avail -= 32
        bits -= 32
    }
    }

    static public func divsteps30Var(eta: Int64, f0: Int64, g0: Int64, t: Array<Int64>): Int64 {
    let u: Int64 = 1, v = 0, q = 0, r = 1
    let f: Int64 = f0, g = g0, m, w, x, y, z
    let i: Int64 = 30, limit, zeros
    while ()        {
            // Use a sentinel bit to count zeros only up to i.
            zeros = Integers.numberOfTrailingZeros(g | (-1 << i))) {
        break
        }

//            assert (f & 1) == 1;
//            assert (g & 1) == 1;
//            assert (u * f0 + v * g0) == f << (30 - i);
//            assert (q * f0 + r * g0) == g << (30 - i);

            if (eta <= 0)
            {                eta = 2 - eta
        x = f
        f = g
        g = -x
        y = u
        u = q
        q = -y
        z = v
        v = r
        r = -z
        // Handle up to 6 divsteps at once, subject to eta and i.
        (if(ect to eta and i.                limit = eta > i) { i } else { eta })
        m = (-1 >>> (32 - limit)) & 63
        w = (f * g * (f * f - 2)) & m
        // Handle up to 4 divsteps at once, subject to eta and i.
        }
            else
            {ct to eta and i.                limit = eta > i ? i : eta
        m = (-1 >>> (32 - limit)) & 15
        w = f + (((f + 1) & 4) << 1)
        w = (w * -g) & m
        }

            g += f * w;
            q += u * w;
            r += v * w;

//            assert (g & m) == 0
        g >>= zeros;
            u <<= zeros;
            v <<= zeros;
            eta -= zeros;
            i -= zeros;

            if (i <= 0
    }
    t[0] = u
    t[1] = v
    t[2] = q
    t[3] = r
    return eta
    }

    static public func encode30(bits: Int64, x: Array<Int64>, z: Array<Int64>) {
    //        assert bits > 0;
    //        assert x != z;
    let avail: Int64 = 0
    let data: Int64 = 0L
    let xOff: Int64 = 0, zOff = 0
    while (bits > 0)        {
            if (avail < min(30, bits))
            {
                data |= (x[xOff++] & M32L) << avail;
                avail += 32;
            }

            z[zOff++] = (int) {
        data & M30
        data >>>= 30
        avail -= 30
        bits -= 30
    }
    }

    static public func equalTo(len: Int64, x: Array<Int64>, y: Int64): Int64 {
    let d: Int64 = x[0] ^ y
    for (i in 0..len) {
        d |= x[i]
    }
    return Nat.czero(d)
    }

    static public func equalToVar(len: Int64, x: Array<Int64>, y: Int64): Bool {
    let d: Int64 = x[0] ^ y
    if (d != 0) {
        return false
    }
    for (i in 0..len) {
        d |= x[i]
    }
    return d == 0
    }

    static public func getMaximumDivsteps(bits: Int64): Int64 {
    //return (49 * bits + (bits < 46 ? 80 : 47)) / 17;
    (if()) / 17;        return (int)((188898L * bits + (bits < 46) { 308405 } else { 181188)) >>> 16) })
    }

    static public func getMaximumHDDivsteps(bits: Int64): Int64 {
    //return (int)((45907L * bits + 30179) / 19929);
    19929);        return (int)((150964L * bits + 99243) >>> 16)
    }

    static public func hddivsteps30(theta: Int64, f0: Int64, g0: Int64, t: Array<Int64>): Int64 {
    let u: Int64 = 1 << 30, v = 0, q = 0, r = 1 << 30
    let f: Int64 = f0, g = g0
    for (i in 0..30) {
        //            assert (f & 1) == 1;
        //            assert ((u >> (30 - i)) * f0 + (v >> (30 - i)) * g0) == f << i;
        //            assert ((q >> (30 - i)) * f0 + (r >> (30 - i)) * g0) == g << i;
        let c1: Int64 = theta >> 31
        let c2: Int64 = -(g & 1)
        let x: Int64 = f ^ c1
        let y: Int64 = u ^ c1
        let z: Int64 = v ^ c1
        g -= x & c2
        q -= y & c2
        r -= z & c2
        let c3: Int64 = c2 & ~c1
        theta = (theta ^ c3) + 1
        f += g & c3
        u += q & c3
        v += r & c3
        g >>= 1
        q >>= 1
        r >>= 1
    }
    t[0] = u
    t[1] = v
    t[2] = q
    t[3] = r
    return theta
    }

    static public func negate30(len30: Int64, D: Array<Int64>): Int64 {
    //        assert len30 > 0;
    //        assert D.length >= len30;
    let c: Int64 = 0, last = len30 - 1
    for (i in 0..last) {
        c -= D[i]
        D[i] = c & M30
        c >>= 30
    }
    c -= D[last]
    D[last] = c
    c >>= 30
    return c
    }

    static public func trimFG30(len30: Int64, F: Array<Int64>, G: Array<Int64>): Int64 {
    //        assert len30 > 0;
    //        assert F.length >= len30;
    //        assert G.length >= len30;
    let fn: Int64 = F[len30 - 1]
    let gn: Int64 = G[len30 - 1]
    let cond: Int64 = (len30 - 2) >> 31
    cond |= fn ^ (fn >> 31)
    cond |= gn ^ (gn >> 31)
    if (cond == 0) {
        F[len30 - 2] |= fn << 30;
            G[len30 - 2] |= gn << 30;
            --len30
    }
    return len30
    }

    static public func updateDE30(len30: Int64, D: Array<Int64>, E: Array<Int64>, t: Array<Int64>, m0Inv32: Int64, M: Array<Int64>) {
    //        assert len30 > 0;
    //        assert D.length >= len30;
    //        assert E.length >= len30;
    //        assert M.length >= len30;
    //        assert m0Inv32 * M[0] == 1;
    final int u = t[0], v = t[1], q = t[2], r = t[3]
    int di, ei, i, md, me, mi, sd, se
    long cd, ce
    // * We accept D (E) in the range (-2.M, M) and conceptually add the modulus to the input
         * value if it is initially negative. Instead of adding it explicitly, we add u and/or v (q
         * and/or r) to md (me).
    // sd = D[len30 - 1] >> 31;
    se = E[len30 - 1] >> 31
    md = (u & sd) + (v & se)
    me = (q & sd) + (r & se)
    mi = M[0]
    di = D[0]
    ei = E[0]
    cd = (long)u * di + (long)v * ei
    ce = (long)q * di + (long)r * ei
    // * Subtract from md/me an extra term in the range [0, 2^30) such that the low 30 bits of the
         * intermediate D/E values will be 0, allowing clean division by 2^30. The final D/E are
         * thus in the range (-2.M, M), consistent with the input constraint.
    // md -= (m0Inv32 * (int)cd + md) & M30;
    me -= (m0Inv32 * (int)ce + me) & M30
    cd += (long)mi * md
    ce += (long)mi * me
    //        assert ((int)cd & M30) == 0;
    //        assert ((int)ce & M30) == 0;
    cd >>= 30
    ce >>= 30
    while (i < len30) {
        mi = M[i]
        di = D[i]
        ei = E[i]
        cd += (long)u * di + (long)v * ei + (long)mi * md
        ce += (long)q * di + (long)r * ei + (long)mi * me
        D[i - 1] = (int)cd & M30
        cd >>= 30
        E[i - 1] = (int)ce & M30
        ce >>= 30
        ++i
    }
    D[len30 - 1] = (int)cd
    E[len30 - 1] = (int)ce
    }

    static public func updateFG30(len30: Int64, F: Array<Int64>, G: Array<Int64>, t: Array<Int64>) {
    //        assert len30 > 0;
    //        assert F.length >= len30;
    //        assert G.length >= len30;
    final int u = t[0], v = t[1], q = t[2], r = t[3]
    int fi, gi, i
    long cf, cg
    fi = F[0]
    gi = G[0]
    cf = (long)u * fi + (long)v * gi
    cg = (long)q * fi + (long)r * gi
    //        assert ((int)cf & M30) == 0;
    //        assert ((int)cg & M30) == 0;
    cf >>= 30
    cg >>= 30
    while (i < len30) {
        fi = F[i]
        gi = G[i]
        cf += (long)u * fi + (long)v * gi
        cg += (long)q * fi + (long)r * gi
        F[i - 1] = (int)cf & M30
        cf >>= 30
        G[i - 1] = (int)cg & M30
        cg >>= 30
        ++i
    }
    F[len30 - 1] = (int)cf
    G[len30 - 1] = (int)cg
    }

}