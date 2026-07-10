// HPSPolynomial.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.HPSPolynomial
// 模块: bouncycastle::pqc::math::ntru

use bouncycastle::pqc::math::ntru::parameters::NTRUHPSParameterSet

class HPSPolynomial {

    public func sqToBytes(len: Int64): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(len)
    int i, j
    let t: Array<Int16> = Array<Int16>(8)
    while (i < params.packDegree() / 8) {
        while (j < 8) {
            t[j] = (short)modQ(this.coeffs[8 * i + j] & 0xffff, params.q())
            j++
        }
        r[11 * i + 0] = (byte)(t[0] & 0xff)
        r[11 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x1f) << 3))
        r[11 * i + 2] = (byte)((t[1] >>> 5) | ((t[2] & 0x03) << 6))
        r[11 * i + 3] = (byte)((t[2] >>> 2) & 0xff)
        r[11 * i + 4] = (byte)((t[2] >>> 10) | ((t[3] & 0x7f) << 1))
        r[11 * i + 5] = (byte)((t[3] >>> 7) | ((t[4] & 0x0f) << 4))
        r[11 * i + 6] = (byte)((t[4] >>> 4) | ((t[5] & 0x01) << 7))
        r[11 * i + 7] = (byte)((t[5] >>> 1) & 0xff)
        r[11 * i + 8] = (byte)((t[5] >>> 9) | ((t[6] & 0x3f) << 2))
        r[11 * i + 9] = (byte)((t[6] >>> 6) | ((t[7] & 0x07) << 5))
        r[11 * i + 10] = (byte)(t[7] >>> 3)
        i++
    }
    while (j < params.packDegree() - 8 * i) {
        t[j] = (short)modQ(this.coeffs[8 * i + j] & 0xffff, params.q())
        j++
    }
    for (; j < 8; j++)        {
            t[j] = 0;
        }
    match (params.packDegree() & 0x07)        {
        case 4:
        {
            r[11 * i + 0] = (byte)(t[0] & 0xff);
            r[11 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x1f) << 3));
            r[11 * i + 2] = (byte)((t[1] >>> 5) | ((t[2] & 0x03) << 6));
            r[11 * i + 3] = (byte)((t[2] >>> 2) & 0xff);
            r[11 * i + 4] = (byte)((t[2] >>> 10) | ((t[3] & 0x7f) << 1));
            r[11 * i + 5] = (byte)((t[3] >>> 7) | ((t[4] & 0x0f) << 4));
            break;
        }
        case 2:
        {
            r[11 * i + 0] = (byte)(t[0] & 0xff);
            r[11 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x1f) << 3));
            r[11 * i + 2] = (byte)((t[1] >>> 5) | ((t[2] & 0x03) << 6)) {
    }
    return r
    }

    public func sqFromBytes(a: Array<Int8>) {
    let n: Int64 = this.coeffs.size
    var i: Int64
    while (i < params.packDegree() / 8) {
        this.coeffs[8 * i + 0] = (short)(((a[11 * i + 0] & 0xff) >>> 0) | (((short)(a[11 * i + 1] & 0xff) & 0x07) << 8))
        this.coeffs[8 * i + 1] = (short)(((a[11 * i + 1] & 0xff) >>> 3) | (((short)(a[11 * i + 2] & 0xff) & 0x3f) << 5))
        this.coeffs[8 * i + 2] = (short)(((a[11 * i + 2] & 0xff) >>> 6) | (((short)(a[11 * i + 3] & 0xff) & 0xff) << 2) | (((short)(a[11 * i + 4] & 0xff) & 0x01) << 10))
        this.coeffs[8 * i + 3] = (short)(((a[11 * i + 4] & 0xff) >>> 1) | (((short)(a[11 * i + 5] & 0xff) & 0x0f) << 7))
        this.coeffs[8 * i + 4] = (short)(((a[11 * i + 5] & 0xff) >>> 4) | (((short)(a[11 * i + 6] & 0xff) & 0x7f) << 4))
        this.coeffs[8 * i + 5] = (short)(((a[11 * i + 6] & 0xff) >>> 7) | (((short)(a[11 * i + 7] & 0xff) & 0xff) << 1) | (((short)(a[11 * i + 8] & 0xff) & 0x03) << 9))
        this.coeffs[8 * i + 6] = (short)(((a[11 * i + 8] & 0xff) >>> 2) | (((short)(a[11 * i + 9] & 0xff) & 0x1f) << 6))
        this.coeffs[8 * i + 7] = (short)(((a[11 * i + 9] & 0xff) >>> 5) | (((short)(a[11 * i + 10] & 0xff) & 0xff) << 3))
        i++
    }
    match (params.packDegree() & 0x07)        {
        case 4:
        {
            this.coeffs[8 * i + 0] = (short)(((a[11 * i + 0] & 0xff) >>> 0) | (((short)(a[11 * i + 1] & 0xff) & 0x07) << 8));
            this.coeffs[8 * i + 1] = (short)(((a[11 * i + 1] & 0xff) >>> 3) | (((short)(a[11 * i + 2] & 0xff) & 0x3f) << 5));
            this.coeffs[8 * i + 2] = (short)(((a[11 * i + 2] & 0xff) >>> 6) | (((short)(a[11 * i + 3] & 0xff) & 0xff) << 2) | (((short)(a[11 * i + 4] & 0xff) & 0x01) << 10));
            this.coeffs[8 * i + 3] = (short)(((a[11 * i + 4] & 0xff) >>> 1) | (((short)(a[11 * i + 5] & 0xff) & 0x0f) << 7));
            break;
        }
        case 2:
        {
            this.coeffs[8 * i + 0] = (short)(((a[11 * i + 0] & 0xff) >>> 0) | (((short)(a[11 * i + 1] & 0xff) & 0x07) << 8));
            this.coeffs[8 * i + 1] = (short)(((a[11 * i + 1] & 0xff) >>> 3) | (((short)(a[11 * i + 2] & 0xff) & 0x3f) << 5)) {
    }
    this.coeffs[n - 1] = 0
    }

    public func lift(a: Polynomial) {
    let n: Int64 = this.coeffs.size
    Array::copyOf(a.coeffs,  n)
    this.z3ToZq()
    }

}