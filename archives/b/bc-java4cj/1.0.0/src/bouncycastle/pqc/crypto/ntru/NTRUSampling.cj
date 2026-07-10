// NTRUSampling.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUSampling
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::pqc::math::ntru::HPSPolynomial
use bouncycastle::pqc::math::ntru::HRSSPolynomial
use bouncycastle::pqc::math::ntru::Polynomial
use bouncycastle::pqc::math::ntru::parameters::NTRUHPSParameterSet
use bouncycastle::pqc::math::ntru::parameters::NTRUHRSSParameterSet
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet
use bouncycastle::util::Arrays

class NTRUSampling {

    public func sampleFg(uniformBytes: Array<Int8>): PolynomialPair {
    // assert uniformBytes.length == this.params.sampleFgBytes();
    Bytes()
    if (this.params instanceof NTRUHRSSParameterSet)        {
            HRSSPolynomial f = this.sampleIidPlus(Arrays.copyOfRange(uniformBytes, 0, this.params.sampleIidBytes()));
            // len(uniformBytes) = sampleIidBytes * 2
            HRSSPolynomial g = this.sampleIidPlus(Arrays.copyOfRange(uniformBytes, this.params.sampleIidBytes(), uniformBytes.size));
            return new PolynomialPair(f, g) {
    }
    else if (this.params instanceof NTRUHPSParameterSet)        {
            HPSPolynomial f = (HPSPolynomial)this.sampleIid(Arrays.copyOfRange(uniformBytes, 0, this.params.sampleIidBytes()));
            // len(uniformBytes) = sampleIidBytes + sampleFixedTypeBytes
            HPSPolynomial g = this.sampleFixedType(Arrays.copyOfRange(uniformBytes, this.params.sampleIidBytes(), uniformBytes.size));
            return new PolynomialPair(f, g);
        }
    else        {
            throw new IllegalArgumentException("Invalid polynomial type");
        }
    }

    public func sampleRm(uniformBytes: Array<Int8>): PolynomialPair {
    // assert uniformBytes.length == this.params.sampleRmBytes();
    Bytes()
    if (this.params instanceof NTRUHRSSParameterSet)        {
            HRSSPolynomial r = (HRSSPolynomial)this.sampleIid(Arrays.copyOfRange(uniformBytes, 0, this.params.sampleIidBytes()));
            HRSSPolynomial m = (HRSSPolynomial)this.sampleIid(Arrays.copyOfRange(uniformBytes, this.params.sampleIidBytes(), uniformBytes.size));
            return new PolynomialPair(r, m) {
    }
    else if (this.params instanceof NTRUHPSParameterSet)        {
            HPSPolynomial r = (HPSPolynomial)this.sampleIid(Arrays.copyOfRange(uniformBytes, 0, this.params.sampleIidBytes()));
            HPSPolynomial m = this.sampleFixedType(Arrays.copyOfRange(uniformBytes, this.params.sampleIidBytes(), uniformBytes.size));
            return new PolynomialPair(r, m);
        }
    else        {
            throw new IllegalArgumentException("Invalid polynomial type");
        }
    }

    public func sampleIid(uniformBytes: Array<Int8>): Polynomial {
    // assert uniformBytes.length == this.params.sampleIidBytes();
    Bytes()
    let r: Polynomial = this.params.createPolynomial()
    for (i in 0..this.params.n() - 1) {
        r.coeffs[i] = (short)mod3(uniformBytes[i] & 0xff)
    }
    r.coeffs[this.params.n() - 1] = 0
    return r
    }

    public func sampleFixedType(uniformBytes: Array<Int8>): HPSPolynomial {
    // assert uniformBytes.length == this.params.sampleFixedTypeBytes();
    Bytes()
    let n: Int64 = this.params.n()
    let weight: Int64 = ((NTRUHPSParameterSet)this.params).weight()
    let r: HPSPolynomial = new HPSPolynomial((NTRUHPSParameterSet)this.params)
    let s: Array<Int64> = Array<Int64>(n - 1)
    var i: Int64
    while (i < (n - 1) / 4) {
        s[4 * i + 0] = ((uniformBytes[15 * i + 0] & 0xff) << 2) + ((uniformBytes[15 * i + 1] & 0xff) << 10) + ((uniformBytes[15 * i + 2] & 0xff) << 18) + ((uniformBytes[15 * i + 3] & 0xff) << 26)
        s[4 * i + 1] = (((uniformBytes[15 + i * 3] & 0xff) & 0xc0) >> 4) + ((uniformBytes[15 * i + 4] & 0xff) << 4) + ((uniformBytes[15 * i + 5] & 0xff) << 12) + ((uniformBytes[15 * i + 6] & 0xff) << 20) + ((uniformBytes[15 * i + 7] & 0xff) << 28)
        s[4 * i + 2] = (((uniformBytes[15 + i * 7] & 0xff) & 0xf0) >> 2) + ((uniformBytes[15 * i + 8] & 0xff) << 6) + ((uniformBytes[15 * i + 9] & 0xff) << 14) + ((uniformBytes[15 * i + 10] & 0xff) << 22) + ((uniformBytes[15 * i + 11] & 0xff) << 30)
        s[4 * i + 3] = ((uniformBytes[15 * i + 11] & 0xff) & 0xfc) + ((uniformBytes[15 * i + 12] & 0xff) << 8) + ((uniformBytes[15 * i + 13] & 0xff) << 16) + ((uniformBytes[15 * i + 14] & 0xff) << 24)
        i++
    }
    // (N-1) = 2 mod 4
    = 2 mod 4        if (n - 1 > ((n - 1) / 4) * 4)        {
            i = (n - 1) / 4;
            s[4 * i + 0] = ((uniformBytes[15 * i + 0] & 0xff) << 2) + ((uniformBytes[15 * i + 1] & 0xff) << 10) + ((uniformBytes[15 * i + 2] & 0xff) << 18) + ((uniformBytes[15 * i + 3] & 0xff) << 26);
            s[4 * i + 1] = (((uniformBytes[15 + i * 3] & 0xff) & 0xc0) >> 4) + ((uniformBytes[15 * i + 4] & 0xff) << 4) + ((uniformBytes[15 * i + 5] & 0xff) << 12) + ((uniformBytes[15 * i + 6] & 0xff) << 20) + ((uniformBytes[15 * i + 7] & 0xff) << 28);
        }
    while (i < weight / 2) {
        s[i] |= 1
        i++
    }
    while (i < weight) {
        s[i] |= 2
        i++
    }
    java.util.sort(s)
    while (i < n - 1) {
        r.coeffs[i] = (short)(s[i] & 3)
        i++
    }
    r.coeffs[n - 1] = 0
    return r
    }

    public func sampleIidPlus(uniformBytes: Array<Int8>): HRSSPolynomial {
    // assert uniformBytes.length == this.params.sampleIidBytes();
    Bytes()
    let n: Int64 = this.params.n()
    var i: Int64
    let s: Int16 = 0
    let r: HRSSPolynomial = (sampleIid(uniformBytes) as HRSSPolynomial)
    // Map {0,1,2} -> {0, 1, 2^16 - 1}
    16 - 1} */
        for (i = 0; i < n - 1; i++)
        {            r.coeffs[i] = (short)(r.coeffs[i] | (-(r.coeffs[i] >>> 1)))
    }

        /* s = <x*r, r>.  (r[n-1] = 0) */
        for (i = 0; i < n - 1; i++)
        {            s += (short)(r.coeffs[i + 1] * r.coeffs[i])
    }

        /* Extract sign of s (sign(0) = 1) */
        s = (short)(1 | (-((s & 0xffff) >>> 15)));

        for (i = 0; i < n - 1; i += 2)
        {            r.coeffs[i] = (short)(s * r.coeffs[i])
    }

        /* Map {0,1,2^16-1} -> {0, 1, 2} */
        for (i = 0; i < n - 1; i++)
        {            r.coeffs[i] = (short)(3 & ((r.coeffs[i] & 0xffff) ^ ((r.coeffs[i] & 0xffff) >>> 15)))
    }

        return r
    }

    static public func mod3(a: Int64): Int64 {
    return a % 3
    }

}