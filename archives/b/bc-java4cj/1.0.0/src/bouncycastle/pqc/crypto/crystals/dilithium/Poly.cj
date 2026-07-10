// Poly.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.Poly
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::crypto::digests::SHAKEDigest

class Poly {

    public func getCoeffIndex(i: Int64): Int64 {
    return this.coeffs[i]
    }

    public func getCoeffs(): Array<Int64> {
    return this.coeffs
    }

    public func setCoeffIndex(i: Int64, val: Int64) {
    this.coeffs[i] = val
    }

    public func setCoeffs(coeffs: Array<Int64>) {
    this.coeffs = coeffs
    }

    public func uniformBlocks(seed: Array<Int8>, nonce: Int16) {
    int i, ctr, off,            buflen = polyUniformNBlocks * symmetric.stream128BlockBytes
    let buf: Array<Int8> = Array<Int8>(buflen + 2)
    symmetric.stream128init(seed, nonce)
    symmetric.stream128squeezeBlocks(buf, 0, buflen)
    ctr = rejectUniform(this, 0, dilithiumN, buf, buflen)
    // ctr can be less than N
    ss than N        while (ctr < dilithiumN)        {
            off = buflen % 3;
            for (i = 0; i < off; ++i)
            {
                buf[i] = buf[buflen - off + i];
            }
            symmetric.stream128squeezeBlocks(buf, off, symmetric.stream128BlockBytes);
            buflen = symmetric.stream128BlockBytes + off;
            ctr += rejectUniform(this, ctr, dilithiumN - ctr, buf, buflen);
        }
    }

    static public func rejectUniform(outputPoly: Poly, coeffOff: Int64, len: Int64, inpBuf: Array<Int8>, buflen: Int64): Int64 {
    int ctr, pos
    var t: Int64
    ctr = pos = 0
    while (ctr < len && pos + 3 <= buflen)        {
            t = (inpBuf[pos++] & 0xFF);
            t |= (inpBuf[pos++] & 0xFF) << 8;
            t |= (inpBuf[pos++] & 0xFF) << 16;
            t &= 0x7FFFFF;

            if (t < DilithiumEngine.DilithiumQ)
            {
                outputPoly.setCoeffIndex(coeffOff + ctr, t) {
        ctr++
        }
    }
    return ctr
    }

    public func uniformEta(seed: Array<Int8>, nonce: Int16) {
    int ctr, polyUniformEtaNBlocks, eta = engine.getDilithiumEta()
    if (engine.getDilithiumEta() == 2)        {
            polyUniformEtaNBlocks = ((136 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes) {
        ; // TODO: change with class
    }
    else if (engine.getDilithiumEta() == 4)        {
            polyUniformEtaNBlocks = ((227 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes); // TODO: change with class
        }
    else        {
            throw new RuntimeException("Wrong Dilithium Eta!");
        }
    let buflen: Int64 = polyUniformEtaNBlocks * symmetric.stream256BlockBytes
    let buf: Array<Int8> = Array<Int8>(buflen)
    symmetric.stream256init(seed, nonce)
    symmetric.stream256squeezeBlocks(buf, 0, buflen)
    ctr = rejectEta(this, 0, dilithiumN, buf, buflen, eta)
    while (ctr < DilithiumEngine.DilithiumN)        {
            symmetric.stream256squeezeBlocks(buf, 0, symmetric.stream256BlockBytes);
            ctr += rejectEta(this, ctr, dilithiumN - ctr, buf, symmetric.stream256BlockBytes, eta) {
    }
    }

    static public func rejectEta(outputPoly: Poly, coeffOff: Int64, len: Int64, buf: Array<Int8>, buflen: Int64, eta: Int64): Int64 {
    int ctr, pos
    int t0, t1
    ctr = pos = 0
    while (ctr < len && pos < buflen)        {
            t0 = (buf[pos] & 0xFF) & 0x0F;
            t1 = (buf[pos++] & 0xFF) >> 4;
            if (eta == 2)
            {
                if (t0 < 15)
                {
                    t0 = t0 - (205 * t0 >> 10) * 5;
                    outputPoly.setCoeffIndex(coeffOff + ctr, 2 - t0);
                    ctr++;
                }
                if (t1 < 15 && ctr < len)
                {
                    t1 = t1 - (205 * t1 >> 10) * 5;
                    outputPoly.setCoeffIndex(coeffOff + ctr, 2 - t1);
                    ctr++;
                }
            }
            else if (eta == 4)
            {
                if (t0 < 9)
                {
                    outputPoly.setCoeffIndex(coeffOff + ctr, 4 - t0);
                    ctr++;
                }
                if (t1 < 9 && ctr < len)
                {
                    outputPoly.setCoeffIndex(coeffOff + ctr, 4 - t1);
                    ctr++;
                }
                // stdout.printf("ctr %d coeff %d\n", ctr, outputPoly.getCoeffIndex(ctr - 1)) {
        }
    }
    return ctr
    }

    public func polyNtt() {
    this.setCoeffs(Ntt.ntt(this.coeffs))
    }

    public func pointwiseMontgomery(v: Poly, w: Poly) {
    var i: Int64
    while (i < dilithiumN) {
        this.setCoeffIndex(i, Reduce.montgomeryReduce((long)((long)v.getCoeffIndex(i) * (long)w.getCoeffIndex(i))))
        ++i
    }
    }

    public func pointwiseAccountMontgomery(u: PolyVecL, v: PolyVecL) {
    var i: Int64
    let t: Poly = Poly(engine)
    this.pointwiseMontgomery(u.getVectorIndex(0), v.getVectorIndex(0))
    while (i < engine.getDilithiumL()) {
        t.pointwiseMontgomery(u.getVectorIndex(i), v.getVectorIndex(i))
        this.addPoly(t)
        ++i
    }
    }

    public func addPoly(a: Poly) {
    var i: Int64
    while (i < dilithiumN) {
        this.setCoeffIndex(i, this.getCoeffIndex(i) + a.getCoeffIndex(i))
        i++
    }
    }

    public func reduce() {
    for (i in 0..dilithiumN) {
        this.setCoeffIndex(i, Reduce.reduce32(this.getCoeffIndex(i)))
    }
    }

    public func invNttToMont() {
    this.setCoeffs(Ntt.invNttToMont(this.getCoeffs()))
    }

    public func conditionalAddQ() {
    for (i in 0..dilithiumN) {
        this.setCoeffIndex(i, Reduce.conditionalAddQ(this.getCoeffIndex(i)))
    }
    }

    public func power2Round(a: Poly) {
    for (i in 0..dilithiumN) {
        let p2r: Array<Int64> = Rounding.power2Round(this.getCoeffIndex(i))
        this.setCoeffIndex(i, p2r[0])
        a.setCoeffIndex(i, p2r[1])
    }
    }

    public func polyt1Pack(): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(DilithiumEngine.DilithiumPolyT1PackedBytes)
    for (i in 0..dilithiumN / 4) {
        out[5 * i + 0] = (byte)(this.coeffs[4 * i + 0] >> 0)
        out[5 * i + 1] = (byte)((this.coeffs[4 * i + 0] >> 8) | (this.coeffs[4 * i + 1] << 2))
        out[5 * i + 2] = (byte)((this.coeffs[4 * i + 1] >> 6) | (this.coeffs[4 * i + 2] << 4))
        out[5 * i + 3] = (byte)((this.coeffs[4 * i + 2] >> 4) | (this.coeffs[4 * i + 3] << 6))
        out[5 * i + 4] = (byte)(this.coeffs[4 * i + 3] >> 2)
    }
    return out
    }

    public func polyt1Unpack(a: Array<Int8>) {
    var i: Int64
    while (i < dilithiumN / 4) {
        this.setCoeffIndex(4 * i + 0, (((a[5 * i + 0] & 0xFF) >> 0) | ((int)(a[5 * i + 1] & 0xFF) << 8)) & 0x3FF)
        this.setCoeffIndex(4 * i + 1, (((a[5 * i + 1] & 0xFF) >> 2) | ((int)(a[5 * i + 2] & 0xFF) << 6)) & 0x3FF)
        this.setCoeffIndex(4 * i + 2, (((a[5 * i + 2] & 0xFF) >> 4) | ((int)(a[5 * i + 3] & 0xFF) << 4)) & 0x3FF)
        this.setCoeffIndex(4 * i + 3, (((a[5 * i + 3] & 0xFF) >> 6) | ((int)(a[5 * i + 4] & 0xFF) << 2)) & 0x3FF)
        ++i
    }
    }

    public func polyEtaPack(out: Array<Int8>, outOff: Int64): Array<Int8> {
    var i: Int64
    let t: Array<Int8> = Array<Int8>(8)
    if (engine.getDilithiumEta() == 2)        {
            for (i = 0; i < dilithiumN / 8; ++i)
            {
                t[0] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 0));
                t[1] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 1));
                t[2] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 2));
                t[3] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 3));
                t[4] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 4));
                t[5] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 5));
                t[6] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 6));
                t[7] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(8 * i + 7));

                out[outOff + 3 * i + 0] = (byte)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
                out[outOff + 3 * i + 1] = (byte)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
                out[outOff + 3 * i + 2] = (byte)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5)) {
        ;
            }
    }
    else if (engine.getDilithiumEta() == 4)        {
            for (i = 0; i < dilithiumN / 2; ++i)
            {
                t[0] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(2 * i + 0));
                t[1] = (byte)(engine.getDilithiumEta() - this.getCoeffIndex(2 * i + 1));
                out[outOff + i] = (byte)(t[0] | t[1] << 4);
            }
        }
    else        {
            throw new RuntimeException("Eta needs to be 2 or 4!");
        }
    return out
    }

    public func polyEtaUnpack(a: Array<Int8>, aOff: Int64) {
    int i, eta = engine.getDilithiumEta()
    if (engine.getDilithiumEta() == 2)        {
            for (i = 0; i < dilithiumN / 8; ++i)
            {
                int base = aOff + 3 * i;
                this.setCoeffIndex(8 * i + 0, (((a[base + 0] & 0xFF) >> 0)) & 7);
                this.setCoeffIndex(8 * i + 1, (((a[base + 0] & 0xFF) >> 3)) & 7);
                this.setCoeffIndex(8 * i + 2, ((a[base + 0] & 0xFF) >> 6) | ((a[base + 1] & 0xFF) << 2) & 7);
                this.setCoeffIndex(8 * i + 3, (((a[base + 1] & 0xFF) >> 1)) & 7);
                this.setCoeffIndex(8 * i + 4, (((a[base + 1] & 0xFF) >> 4)) & 7);
                this.setCoeffIndex(8 * i + 5, ((a[base + 1] & 0xFF) >> 7) | ((a[base + 2] & 0xFF) << 1) & 7);
                this.setCoeffIndex(8 * i + 6, (((a[base + 2] & 0xFF) >> 2)) & 7);
                this.setCoeffIndex(8 * i + 7, (((a[base + 2] & 0xFF) >> 5)) & 7);

                this.setCoeffIndex(8 * i + 0, eta - this.getCoeffIndex(8 * i + 0));
                this.setCoeffIndex(8 * i + 1, eta - this.getCoeffIndex(8 * i + 1));
                this.setCoeffIndex(8 * i + 2, eta - this.getCoeffIndex(8 * i + 2));
                this.setCoeffIndex(8 * i + 3, eta - this.getCoeffIndex(8 * i + 3));
                this.setCoeffIndex(8 * i + 4, eta - this.getCoeffIndex(8 * i + 4));
                this.setCoeffIndex(8 * i + 5, eta - this.getCoeffIndex(8 * i + 5));
                this.setCoeffIndex(8 * i + 6, eta - this.getCoeffIndex(8 * i + 6));
                this.setCoeffIndex(8 * i + 7, eta - this.getCoeffIndex(8 * i + 7)) {
        ;
            }
    }
    else if (engine.getDilithiumEta() == 4)        {
            for (i = 0; i < dilithiumN / 2; ++i)
            {
                this.setCoeffIndex(2 * i + 0, a[aOff + i] & 0x0F);
                this.setCoeffIndex(2 * i + 1, (a[aOff + i] & 0xFF) >> 4);
                this.setCoeffIndex(2 * i + 0, eta - this.getCoeffIndex(2 * i + 0));
                this.setCoeffIndex(2 * i + 1, eta - this.getCoeffIndex(2 * i + 1));
            }
        }
    }

    public func polyt0Pack(out: Array<Int8>, outOff: Int64): Array<Int8> {
    var i: Int64
    let t: Array<Int64> = Array<Int64>(8)
    while (i < dilithiumN / 8) {
        t[0] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 0)
        t[1] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 1)
        t[2] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 2)
        t[3] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 3)
        t[4] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 4)
        t[5] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 5)
        t[6] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 6)
        t[7] = (1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 7)
        let base: Int64 = outOff + 13 * i
        out[base + 0] = (byte)(t[0])
        out[base + 1] = (byte)(t[0] >> 8)
        out[base + 1] = (byte)(out[base + 1] | (byte)(t[1] << 5))
        out[base + 2] = (byte)(t[1] >> 3)
        out[base + 3] = (byte)(t[1] >> 11)
        out[base + 3] = (byte)(out[base + 3] | (byte)(t[2] << 2))
        out[base + 4] = (byte)(t[2] >> 6)
        out[base + 4] = (byte)(out[base + 4] | (byte)(t[3] << 7))
        out[base + 5] = (byte)(t[3] >> 1)
        out[base + 6] = (byte)(t[3] >> 9)
        out[base + 6] = (byte)(out[base + 6] | (byte)(t[4] << 4))
        out[base + 7] = (byte)(t[4] >> 4)
        out[base + 8] = (byte)(t[4] >> 12)
        out[base + 8] = (byte)(out[base + 8] | (byte)(t[5] << 1))
        out[base + 9] = (byte)(t[5] >> 7)
        out[base + 9] = (byte)(out[base + 9] | (byte)(t[6] << 6))
        out[base + 10] = (byte)(t[6] >> 2)
        out[base + 11] = (byte)(t[6] >> 10)
        out[base + 11] = (byte)(out[base + 11] | (byte)(t[7] << 3))
        out[base + 12] = (byte)(t[7] >> 5)
        ++i
    }
    return out
    }

    public func polyt0Unpack(a: Array<Int8>, aOff: Int64) {
    var i: Int64
    while (i < dilithiumN / 8) {
        let base: Int64 = aOff + 13 * i
        this.setCoeffIndex(8 * i + 0,                (                    (a[base + 0] & 0xFF) |                        ((a[base + 1] & 0xFF) << 8)                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 1,                (                    (((a[base + 1] & 0xFF) >> 5) |                        ((a[base + 2] & 0xFF) << 3)) |                        ((a[base + 3] & 0xFF) << 11)                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 2,                (                    (((a[base + 3] & 0xFF) >> 2) |                        ((a[base + 4] & 0xFF) << 6))                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 3,                (                    (((a[base + 4] & 0xFF) >> 7) |                        ((a[base + 5] & 0xFF) << 1)) |                        ((a[base + 6] & 0xFF) << 9)                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 4,                (                    (((a[base + 6] & 0xFF) >> 4) |                        ((a[base + 7] & 0xFF) << 4)) |                        ((a[base + 8] & 0xFF) << 12)                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 5,                (                    (((a[base + 8] & 0xFF) >> 1) |                        ((a[base + 9] & 0xFF) << 7))                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 6,                (                    (((a[base + 9] & 0xFF) >> 6) |                        ((a[base + 10] & 0xFF) << 2)) |                        ((a[base + 11] & 0xFF) << 10)                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 7,                (                    ((a[base + 11] & 0xFF) >> 3 |                        ((a[base + 12] & 0xFF) << 5))                ) & 0x1FFF)
        this.setCoeffIndex(8 * i + 0, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 0)))
        this.setCoeffIndex(8 * i + 1, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 1)))
        this.setCoeffIndex(8 * i + 2, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 2)))
        this.setCoeffIndex(8 * i + 3, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 3)))
        this.setCoeffIndex(8 * i + 4, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 4)))
        this.setCoeffIndex(8 * i + 5, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 5)))
        this.setCoeffIndex(8 * i + 6, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 6)))
        this.setCoeffIndex(8 * i + 7, ((1 << (DilithiumEngine.DilithiumD - 1)) - this.getCoeffIndex(8 * i + 7)))
        ++i
    }
    }

    public func uniformGamma1(seed: Array<Int8>, nonce: Int16) {
    let buf: Array<Int8> = Array<Int8>(engine.getPolyUniformGamma1NBlocks() * symmetric.stream256BlockBytes)
    symmetric.stream256init(seed, nonce)
    symmetric.stream256squeezeBlocks(buf, 0, engine.getPolyUniformGamma1NBlocks() * symmetric.stream256BlockBytes)
    // todo this is final
    this.unpackZ(buf)
    }

    public func unpackZ(a: Array<Int8>) {
    var i: Int64
    if (engine.getDilithiumGamma1() == (1 << 17))        {
            for (i = 0; i < dilithiumN / 4; ++i)
            {
                this.setCoeffIndex(4 * i + 0,
                    (
                        (((a[9 * i + 0] & 0xFF)) |
                            ((a[9 * i + 1] & 0xFF) << 8)) |
                            ((a[9 * i + 2] & 0xFF) << 16)
                    ) & 0x3FFFF);
                this.setCoeffIndex(4 * i + 1,
                    (
                        (((a[9 * i + 2] & 0xFF) >> 2) |
                            ((a[9 * i + 3] & 0xFF) << 6)) |
                            ((a[9 * i + 4] & 0xFF) << 14)
                    ) & 0x3FFFF);
                this.setCoeffIndex(4 * i + 2,
                    (
                        (((a[9 * i + 4] & 0xFF) >> 4) |
                            ((a[9 * i + 5] & 0xFF) << 4)) |
                            ((a[9 * i + 6] & 0xFF) << 12)
                    ) & 0x3FFFF);
                this.setCoeffIndex(4 * i + 3,
                    (
                        (((a[9 * i + 6] & 0xFF) >> 6) |
                            ((a[9 * i + 7] & 0xFF) << 2)) |
                            ((a[9 * i + 8] & 0xFF) << 10)
                    ) & 0x3FFFF);


                this.setCoeffIndex(4 * i + 0, engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 0));
                this.setCoeffIndex(4 * i + 1, engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 1));
                this.setCoeffIndex(4 * i + 2, engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 2));
                this.setCoeffIndex(4 * i + 3, engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 3)) {
        ;
            }
    }
    else if (engine.getDilithiumGamma1() == (1 << 19))        {
            for (i = 0; i < dilithiumN / 2; ++i)
            {
                this.setCoeffIndex(2 * i + 0,
                    (
                        (((a[5 * i + 0] & 0xFF)) |
                            ((a[5 * i + 1] & 0xFF) << 8)) |
                            ((a[5 * i + 2] & 0xFF) << 16)
                    ) & 0xFFFFF);
                this.setCoeffIndex(2 * i + 1,
                    (
                        (((a[5 * i + 2] & 0xFF) >> 4) |
                            ((a[5 * i + 3] & 0xFF) << 4)) |
                            ((a[5 * i + 4] & 0xFF) << 12)
                    ) & 0xFFFFF);

                this.setCoeffIndex(2 * i + 0, engine.getDilithiumGamma1() - this.getCoeffIndex(2 * i + 0));
                this.setCoeffIndex(2 * i + 1, engine.getDilithiumGamma1() - this.getCoeffIndex(2 * i + 1));
            }
        }
    else        {
            throw new RuntimeException("Wrong Dilithiumn Gamma1!");
        }
    }

    public func decompose(a: Poly) {
    var i: Int64
    while (i < dilithiumN) {
        let decomp: Array<Int64> = Rounding.decompose(this.getCoeffIndex(i), engine.getDilithiumGamma2())
        this.setCoeffIndex(i, decomp[1])
        a.setCoeffIndex(i, decomp[0])
        ++i
    }
    }

    public func w1Pack(): Array<Int8> {
    var i: Int64
    let out: Array<Int8> = Array<Int8>(engine.getDilithiumPolyW1PackedBytes())
    if (engine.getDilithiumGamma2() == (DilithiumEngine.DilithiumQ - 1) / 88)        {
            for (i = 0; i < dilithiumN / 4; ++i)
            {
                out[3 * i + 0] = (byte)(((byte)this.getCoeffIndex(4 * i + 0)) | (this.getCoeffIndex(4 * i + 1) << 6));
                out[3 * i + 1] = (byte)((byte)(this.getCoeffIndex(4 * i + 1) >> 2) | (this.getCoeffIndex(4 * i + 2) << 4));
                out[3 * i + 2] = (byte)((byte)(this.getCoeffIndex(4 * i + 2) >> 4) | (this.getCoeffIndex(4 * i + 3) << 2)) {
        ;
            }
    }
    else if (engine.getDilithiumGamma2() == (DilithiumEngine.DilithiumQ - 1) / 32)        {
            for (i = 0; i < dilithiumN / 2; ++i)
            {
                out[i] = (byte)(this.getCoeffIndex(2 * i + 0) | (this.getCoeffIndex(2 * i + 1) << 4));
            }
        }
    return out
    }

    public func challenge(seed: Array<Int8>) {
    int i, b = 0, pos
    var signs: Int64
    let buf: Array<Int8> = Array<Int8>(symmetric.stream256BlockBytes)
    let shake256Digest: SHAKEDigest = SHAKEDigest(256)
    shake256Digest.update(seed, 0, engine.getDilithiumCTilde())
    shake256Digest.doOutput(buf, 0, symmetric.stream256BlockBytes)
    signs = 0L
    while (i < 8) {
        signs |= (long)(buf[i] & 0xFF) << 8 * i
        ++i
    }
    pos = 8
    while (i < dilithiumN) {
        this.setCoeffIndex(i, 0)
        ++i
    }
    while (i < dilithiumN) {
        while (true) {
            if (pos >= symmetric.stream256BlockBytes)                {
                    shake256Digest.doOutput(buf, 0, symmetric.stream256BlockBytes) {
                ;
                    pos = 0
            }
            b = (buf[pos++] & 0xFF)
            if (!(b > i)) {
                break
            }
        }
        this.setCoeffIndex(i, this.getCoeffIndex(b))
        this.setCoeffIndex(b, (int)(1 - 2 * (signs & 1)))
        signs = (long)(signs >> 1)
        ++i
    }
    }

    public func checkNorm(B: Int64): Bool {
    int i, t
    if (B > (DilithiumEngine.DilithiumQ - 1) / 8) {
        return true
    }
    while (i < dilithiumN) {
        t = this.getCoeffIndex(i) >> 31
        t = this.getCoeffIndex(i) - (t & 2 * this.getCoeffIndex(i))
        if (t >= B) {
            return true
        }
        ++i
    }
    return false
    }

    public func subtract(inpPoly: Poly) {
    for (i in 0..dilithiumN) {
        this.setCoeffIndex(i, this.getCoeffIndex(i) - inpPoly.getCoeffIndex(i))
    }
    }

    public func polyMakeHint(a0: Poly, a1: Poly): Int64 {
    int i, s = 0
    while (i < dilithiumN) {
        this.setCoeffIndex(i, Rounding.makeHint(a0.getCoeffIndex(i), a1.getCoeffIndex(i), engine))
        s += this.getCoeffIndex(i)
        ++i
    }
    return s
    }

    public func polyUseHint(a: Poly, h: Poly) {
    for (i in 0..dilithiumN) {
        this.setCoeffIndex(i, Rounding.useHint(a.getCoeffIndex(i), h.getCoeffIndex(i), engine.getDilithiumGamma2()))
    }
    }

    public func zPack(): Array<Int8> {
    let outBytes: Array<Int8> = Array<Int8>(engine.getDilithiumPolyZPackedBytes())
    var i: Int64
    let t: Array<Int64> = Array<Int64>(4)
    if (engine.getDilithiumGamma1() == (1 << 17))        {
            for (i = 0; i < dilithiumN / 4; ++i)
            {
                t[0] = engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 0);
                t[1] = engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 1);
                t[2] = engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 2);
                t[3] = engine.getDilithiumGamma1() - this.getCoeffIndex(4 * i + 3);

                outBytes[9 * i + 0] = (byte)t[0];
                outBytes[9 * i + 1] = (byte)(t[0] >> 8);
                outBytes[9 * i + 2] = (byte)((byte)(t[0] >> 16) | (t[1] << 2));
                outBytes[9 * i + 3] = (byte)(t[1] >> 6);
                outBytes[9 * i + 4] = (byte)((byte)(t[1] >> 14) | (t[2] << 4));
                outBytes[9 * i + 5] = (byte)(t[2] >> 4);
                outBytes[9 * i + 6] = (byte)((byte)(t[2] >> 12) | (t[3] << 6));
                outBytes[9 * i + 7] = (byte)(t[3] >> 2);
                outBytes[9 * i + 8] = (byte)(t[3] >> 10) {
        ;
            }
    }
    else if (engine.getDilithiumGamma1() == (1 << 19))        {
            for (i = 0; i < dilithiumN / 2; ++i)
            {
                t[0] = engine.getDilithiumGamma1() - this.getCoeffIndex(2 * i + 0);
                t[1] = engine.getDilithiumGamma1() - this.getCoeffIndex(2 * i + 1);

                outBytes[5 * i + 0] = (byte)t[0];
                outBytes[5 * i + 1] = (byte)(t[0] >> 8);
                outBytes[5 * i + 2] = (byte)((byte)(t[0] >> 16) | (t[1] << 4));
                outBytes[5 * i + 3] = (byte)(t[1] >> 4);
                outBytes[5 * i + 4] = (byte)(t[1] >> 12);

            }
        }
    else        {
            throw new RuntimeException("Wrong Dilithium Gamma1!");
        }
    return outBytes
    }

    public func shiftLeft() {
    for (i in 0..dilithiumN) {
        this.setCoeffIndex(i, this.getCoeffIndex(i) << DilithiumEngine.DilithiumD)
    }
    }

    public func toString(): String {
    let out: StringBuilder = StringBuilder()
    out.append("[")
    for (i in 0..coeffs.size) {
        out.append(coeffs[i])
        if (i != coeffs.size - 1)            {
                out.append(", ") {
        }
    }
    out.append("]")
    return out.toString()
    }

}