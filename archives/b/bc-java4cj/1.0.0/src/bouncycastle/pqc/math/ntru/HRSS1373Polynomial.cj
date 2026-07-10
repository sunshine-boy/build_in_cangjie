// HRSS1373Polynomial.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.HRSS1373Polynomial
// 模块: bouncycastle::pqc::math::ntru

use bouncycastle::pqc::math::ntru::parameters::NTRUHRSSParameterSet

class HRSS1373Polynomial {

    public func sqToBytes(len: Int64): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(len)
    int i, j
    let t: Array<Int16> = Array<Int16>(4)
    while (i < params.packDegree() / 4) {
        while (j < 4) {
            t[j] = (short)modQ(this.coeffs[4 * i + j] & 0xffff, params.q())
            j++
        }
        //     t0   t1  t2  t3
        //  r0  8
        //  r1  6 | 2
        //  r2      8
        //  r3      4 | 4
        //  r4          8
        //  r5          2 | 6
        //  r6              8
        t1  t2  t3   //  r0  8/  r1  6 | 2/  r2      83      4 | 44          8       2 | 6           8            r[7 * i + 0] = (byte)(t[0] & 0xff)
        r[7 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x03) << 6))
        r[7 * i + 2] = (byte)((t[1] >>> 2) & 0xff)
        r[7 * i + 3] = (byte)((t[1] >>> 10) | ((t[2] & 0x0f) << 4))
        r[7 * i + 4] = (byte)((t[2] >>> 4) & 0xff)
        r[7 * i + 5] = (byte)((t[2] >>> 12) | ((t[3] & 0x3f) << 2))
        r[7 * i + 6] = (byte)(t[3] >>> 6)
        i++
    }
    // i=NTRU_PACK_DEG/4;
    CK_DEG/4
    if (params.packDegree() % 4 == 2)        {
            t[0] = (short)modQ(this.coeffs[params.packDegree() - 2] & 0xffff, params.q());
            t[1] = (short)modQ(this.coeffs[params.packDegree() - 1] & 0xffff, params.q());
            r[7 * i + 0] = (byte)(t[0] & 0xff);
            r[7 * i + 1] = (byte)((t[0] >>> 8) | ((t[1] & 0x03) << 6));
            r[7 * i + 2] = (byte)((t[1] >>> 2) & 0xff);
            r[7 * i + 3] = (byte)(t[1] >>> 10) {
    }
    return r
    }

    public func sqFromBytes(a: Array<Int8>) {
    var i: Int64
    while (i < params.packDegree() / 4) {
        this.coeffs[4 * i + 0] = (short)((a[7 * i + 0] & 0xff) | (((short)(a[7 * i + 1] & 0xff) & 0x3f) << 8))
        this.coeffs[4 * i + 1] = (short)(((a[7 * i + 1] & 0xff) >>> 6) | (((short)(a[7 * i + 2] & 0xff)) << 2) | ((short)(a[7 * i + 3] & 0x0f) << 10))
        this.coeffs[4 * i + 2] = (short)(((a[7 * i + 3] & 0xff) >>> 4) | (((short)(a[7 * i + 4] & 0xff) & 0xff) << 4) | ((short)(a[7 * i + 5] & 0x03) << 12))
        this.coeffs[4 * i + 3] = (short)(((a[7 * i + 5] & 0xff) >>> 2) | (((short)(a[7 * i + 6] & 0xff)) << 6))
        i++
    }
    // i=NTRU_PACK_DEG/4;
    CK_DEG/4
    if (params.packDegree() % 4 == 2)        {
            this.coeffs[4 * i + 0] = (short)(a[7 * i + 0] | ((a[7 * i + 1] & 0x3f) << 8));
            this.coeffs[4 * i + 1] = (short)((a[7 * i + 1] >>> 6) | (((short)a[7 * i + 2]) << 2) | (((short)a[7 * i + 3] & 0x0f) << 10)) {
    }
    this.coeffs[params.n() - 1] = 0
    }

}