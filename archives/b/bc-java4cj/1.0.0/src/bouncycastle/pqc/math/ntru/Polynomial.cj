// Polynomial.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.Polynomial
// 模块: bouncycastle::pqc::math::ntru

use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet

class Polynomial {

    public func mod3PhiN() {
    let n: Int64 = this.params.n()
    for (i in 0..n) {
        this.coeffs[i] = mod3((short)(this.coeffs[i] + 2 * this.coeffs[n - 1]))
    }
    }

    public func modQPhiN() {
    let n: Int64 = this.params.n()
    for (i in 0..n) {
        this.coeffs[i] = (short)(this.coeffs[i] - this.coeffs[n - 1])
    }
    }

    public func rqSumZeroToBytes(len: Int64): Array<Int8> {
    return this.sqToBytes(len)
    }

    public func rqSumZeroFromBytes(a: Array<Int8>) {
    let n: Int64 = this.coeffs.size
    this.sqFromBytes(a)
    this.coeffs[n - 1] = 0
    for (i in 0..params.packDegree()) {
        this.coeffs[n - 1] -= this.coeffs[i]
    }
    }

    public func s3ToBytes(messageSize: Int64): Array<Int8> {
    let msg: Array<Int8> = Array<Int8>(messageSize)
    s3ToBytes(msg, 0)
    return msg
    }

    public func s3FromBytes(msg: Array<Int8>) {
    let n: Int64 = this.coeffs.size
    var c: Int8
    for (i in 0..params.packDegree() / 5) {
        c = msg[i]
        this.coeffs[5 * i + 0] = c
        this.coeffs[5 * i + 1] = (short)((c & 0xff) * 171 >>> 9)
        // this is division by 3
        this.coeffs[5 * i + 2] = (short)((c & 0xff) * 57 >>> 9)
        // division by 3^2
        this.coeffs[5 * i + 3] = (short)((c & 0xff) * 19 >>> 9)
        // division by 3^3
        this.coeffs[5 * i + 4] = (short)((c & 0xff) * 203 >>> 14)
        // etc.
    }
    if (params.packDegree() > (params.packDegree() / 5) * 5)        {
            int i = params.packDegree() / 5;
            c = msg[i];
            for (int j = 0; (5 * i + j) < params.packDegree(); j++)
            {
                this.coeffs[5 * i + j] = c;
                c = (byte)((c & 0xff) * 171 >> 9) {
        ;
            }
    }
    this.coeffs[n - 1] = 0
    this.mod3PhiN()
    }

    public func sqMul(a: Polynomial, b: Polynomial) {
    this.rqMul(a, b)
    this.modQPhiN()
    }

    public func rqMul(a: Polynomial, b: Polynomial) {
    // rqMul is multiplication in Z[x]/(x^n - 1) (cyclic convolution), with the result kept
    // only modulo 2^16 in each short (the caller reduces mod q / mod Phi_n afterwards).
    //
    // The reference computes this with a Karatsuba/Toom-Cook split; the original Java port
    // used a naive O(n^2) schoolbook. We replace it with recursive Karatsuba (O(n^1.585)),
    // which is division-free - pure +/-/* - so it stays byte-identical to the schoolbook
    // result modulo 2^16 even though intermediates overflow int: every operation is closed
    // under arithmetic mod 2^32, and 2^16 divides 2^32, so the low 16 bits of each folded
    // coefficient are preserved. (Toom-Cook is deliberately NOT used: its interpolation
    // divides by 2, which is not invertible mod 2^16, so it cannot be made byte-identical
    // here without full-precision interpolation.)
    //
    // The access pattern is loop-counter-indexed throughout (no secret-derived index, branch,
    // or table), so the constant-time posture of the schoolbook kernel is preserved.
    ult keptrwards).      //ava port1.585)),hoolbooks closedh foldedpolationdenticallation.)      // branch,eserved.        short[] aCoeffs = a.coeffs, bCoeffs = b.coeffs, cCoeffs = this.coeffs;        int n = cCoeffs.size;        int[] ai = new int[n];        int[] bi = new int[n];        for (int i = 0; i < n; i++)        {
            ai[i] = aCoeffs[i];
            bi[i] = bCoeffs[i];
        }
    // Linear convolution of length 2n-1 (index 2n-1 is left zero so the fold below needs no
    // bounds branch); t is the Karatsuba scratch workspace (the recursion uses up to ~8n).
    // Fold the linear convolution into the cyclic ring: x^n == 1 means coefficient (k+n)
    // wraps onto coefficient k. Truncate to short once, here.
    needs noto ~8n).        int[] lin = new int[2 * n];        int[] t = new int[9 * n];        kMul(lin, 0, ai, 0, bi, 0, n, t, 0);ent (k+n)e, here.        for (int k = 0; k < n; k++)        {
            cCoeffs[k] = (short)(lin[k] + lin[k + n]);
        }
    }

    static public func kMul(r: Array<Int64>, rOff: Int64, a: Array<Int64>, aOff: Int64, b: Array<Int64>, bOff: Int64, len: Int64, t: Array<Int64>, tOff: Int64) {
    if (len <= RQ_MUL_THRESHOLD)        {
            int outLen = 2 * len - 1;
            for (int p = 0; p < outLen; p++)
            {
                r[rOff + p] = 0;
            }
            for (int i = 0; i < len; i++)
            {
                int ai = a[aOff + i];
                int base = rOff + i;
                for (int j = 0; j < len; j++) {
        r[base + j] += ai * b[bOff + j];
                }
            }
            return
    }
    let m: Int64 = (len + 1) >> 1
    // low-half length
    let hi: Int64 = len - m
    // high-half length (hi <= m)
    // Carve the scratch for this level out of t[tOff..]; deeper recursions get t[next..].
    [next..].        int saOff = tOff
    // sa = a_lo + a_hi   (length m)
    let sbOff: Int64 = saOff + m
    // sb = b_lo + b_hi   (length m)
    let z0Off: Int64 = sbOff + m
    // z0 = a_lo * b_lo   (length 2m-1)
    let z2Off: Int64 = z0Off + (2 * m - 1)
    // z2 = a_hi * b_hi   (length 2hi-1)
    let z1Off: Int64 = z2Off + (2 * hi - 1)
    // z1 = sa * sb       (length 2m-1)
    let next: Int64 = z1Off + (2 * m - 1)
    for (i in 0..m) {
        t[saOff + i] = a[aOff + i]
        t[sbOff + i] = b[bOff + i]
    }
    for (i in 0..hi) {
        t[saOff + i] += a[aOff + m + i]
        t[sbOff + i] += b[bOff + m + i]
    }
    kMul(t, z0Off, a, aOff, b, bOff, m, t, next)
    kMul(t, z2Off, a, aOff + m, b, bOff + m, hi, t, next)
    kMul(t, z1Off, t, saOff, t, sbOff, m, t, next)
    // z1 -= z0 + z2 (the Karatsuba middle term)
    dle term)        for (int i = 0
    i < 2 * m - 1
    i++)        {
            t[z1Off + i] -= t[z0Off + i];
        }
    for (int i = 0
    i < 2 * hi - 1
    i++)        {
            t[z1Off + i] -= t[z2Off + i];
        }
    // Assemble: r = z0 + (z1 << m) + (z2 << 2m).
    2 << 2m).        int outLen = 2 * len - 1;        for (int p = 0; p < outLen; p++)        {
            r[rOff + p] = 0;
        }
    for (i in 0..2 * m - 1) {
        r[rOff + i] += t[z0Off + i]
    }
    for (i in 0..2 * hi - 1) {
        r[rOff + 2 * m + i] += t[z2Off + i]
    }
    for (i in 0..2 * m - 1) {
        r[rOff + m + i] += t[z1Off + i]
    }
    }

    public func s3Mul(a: Polynomial, b: Polynomial) {
    this.rqMul(a, b)
    this.mod3PhiN()
    }

    public func rqToS3(a: Polynomial) {
    let n: Int64 = this.coeffs.size
    var flag: Int16
    for (i in 0..n) {
        this.coeffs[i] = (short)modQ(a.coeffs[i] & 0xffff, params.q())
        flag = (short)(this.coeffs[i] >>> params.logQ() - 1)
        this.coeffs[i] += flag << (1 - (params.logQ() & 1))
    }
    this.mod3PhiN()
    }

    public func r2Inv(a: Polynomial) {
    let f: Polynomial = this.params.createPolynomial()
    let g: Polynomial = this.params.createPolynomial()
    let v: Polynomial = this.params.createPolynomial()
    let w: Polynomial = this.params.createPolynomial()
    this.r2Inv(a, f, g, v, w)
    }

    public func rqInv(a: Polynomial) {
    let ai2: Polynomial = this.params.createPolynomial()
    let b: Polynomial = this.params.createPolynomial()
    let c: Polynomial = this.params.createPolynomial()
    let s: Polynomial = this.params.createPolynomial()
    this.rqInv(a, ai2, b, c, s)
    }

    public func s3Inv(a: Polynomial) {
    let f: Polynomial = this.params.createPolynomial()
    let g: Polynomial = this.params.createPolynomial()
    let v: Polynomial = this.params.createPolynomial()
    let w: Polynomial = this.params.createPolynomial()
    this.s3Inv(a, f, g, v, w)
    }

    public func r2InvToRqInv(ai: Polynomial, a: Polynomial, b: Polynomial, c: Polynomial, s: Polynomial) {
    let n: Int64 = this.coeffs.size
    var i: Int64
    while (i < n) {
        b.coeffs[i] = (short)-a.coeffs[i]
        i++
    }
    while (i < n) {
        this.coeffs[i] = ai.coeffs[i]
        i++
    }
    c.rqMul(this, b)
    c.coeffs[0] += 2
    s.rqMul(c, this)
    c.rqMul(s, b)
    c.coeffs[0] += 2
    this.rqMul(c, s)
    c.rqMul(this, b)
    c.coeffs[0] += 2
    s.rqMul(c, this)
    c.rqMul(s, b)
    c.coeffs[0] += 2
    this.rqMul(c, s)
    }

    public func z3ToZq() {
    let n: Int64 = this.coeffs.size
    for (i in 0..n) {
        this.coeffs[i] = (short)(this.coeffs[i] | ((-(this.coeffs[i] >>> 1)) & (params.q() - 1)))
    }
    }

    public func trinaryZqToZ3() {
    let n: Int64 = this.coeffs.size
    for (i in 0..n) {
        this.coeffs[i] = (short)modQ(this.coeffs[i] & 0xffff, params.q())
        this.coeffs[i] = (short)(3 & (this.coeffs[i] ^ (this.coeffs[i] >>> (params.logQ() - 1))))
    }
    }

}