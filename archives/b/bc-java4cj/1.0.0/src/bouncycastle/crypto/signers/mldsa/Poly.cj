// Poly.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.mldsa.Poly
// 模块: bouncycastle::crypto::signers::mldsa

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
    ctr = rejectUniform(this, 0, DilithiumN, buf, buflen)
    // ctr can be less than N
    ss than N        while (ctr < DilithiumN)        {
            off = buflen % 3;
            for (i = 0; i < off; ++i)
            {
                buf[i] = buf[buflen - off + i];
            }
            symmetric.stream128squeezeBlocks(buf, off, symmetric.stream128BlockBytes);
            buflen = symmetric.stream128BlockBytes + off;
            ctr += rejectUniform(this, ctr, DilithiumN - ctr, buf, buflen);
        }
    }

    static public func rejectUniform(outputPoly: Poly, coeffOff: Int64, len: Int64, inpBuf: Array<Int8>, buflen: Int64): Int64 {
    let outCoeffs: Array<Int64> = outputPoly.coeffs
    let ctr: Int64 = 0, pos = 0
    var t: Int64
    while (ctr < len && pos + 3 <= buflen)        {
            t = (inpBuf[pos++] & 0xFF);
            t |= (inpBuf[pos++] & 0xFF) << 8;
            t |= (inpBuf[pos++] & 0xFF) << 16;
            t &= 0x7FFFFF;

            if (t < MLDSAEngine.DilithiumQ) {
        outCoeffs[coeffOff + ctr] = t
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
    ctr = rejectEta(this, 0, DilithiumN, buf, buflen, eta)
    while (ctr < MLDSAEngine.DilithiumN)        {
            symmetric.stream256squeezeBlocks(buf, 0, symmetric.stream256BlockBytes);
            ctr += rejectEta(this, ctr, DilithiumN - ctr, buf, symmetric.stream256BlockBytes, eta) {
    }
    }

    static public func rejectEta(outputPoly: Poly, coeffOff: Int64, len: Int64, buf: Array<Int8>, buflen: Int64, eta: Int64): Int64 {
    let outCoeffs: Array<Int64> = outputPoly.coeffs
    let ctr: Int64 = 0, pos = 0
    int t0, t1
    while (ctr < len && pos < buflen)        {
            t0 = (buf[pos] & 0xFF) & 0x0F;
            t1 = (buf[pos++] & 0xFF) >> 4;
            if (eta == 2)
            {
                if (t0 < 15)
                {
                    t0 = t0 - (205 * t0 >> 10) * 5;
                    outCoeffs[coeffOff + ctr] = 2 - t0;
                    ctr++;
                }
                if (t1 < 15 && ctr < len)
                {
                    t1 = t1 - (205 * t1 >> 10) * 5;
                    outCoeffs[coeffOff + ctr] = 2 - t1;
                    ctr++;
                }
            }
            else if (eta == 4)
            {
                if (t0 < 9)
                {
                    outCoeffs[coeffOff + ctr] = 4 - t0;
                    ctr++;
                }
                if (t1 < 9 && ctr < len) {
        outCoeffs[coeffOff + ctr] = 4 - t1
        ctr++
        }
            }
    }
    return ctr
    }

    public func polyNtt() {
    Ntt.ntt(this.coeffs)
    }

    public func pointwiseMontgomery(v: Poly, w: Poly) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let vCoeffs: Array<Int64> = v.coeffs
    let wCoeffs: Array<Int64> = w.coeffs
    for (i in 0..DilithiumN) {
        thisCoeffs[i] = Reduce.montgomeryReduce((long)vCoeffs[i] * (long)wCoeffs[i])
    }
    }

    public func pointwiseAccountMontgomery(u: PolyVec, v: PolyVec) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let L: Int64 = engine.getDilithiumL()
    let u0: Array<Int64> = u.getVectorIndex(0).coeffs
    let v0: Array<Int64> = v.getVectorIndex(0).coeffs
    for (k in 0..DilithiumN) {
        thisCoeffs[k] = Reduce.montgomeryReduce((long)u0[k] * (long)v0[k])
    }
    for (i in 0..L) {
        let ui: Array<Int64> = u.getVectorIndex(i).coeffs
        let vi: Array<Int64> = v.getVectorIndex(i).coeffs
        for (k in 0..DilithiumN) {
            thisCoeffs[k] += Reduce.montgomeryReduce((long)ui[k] * (long)vi[k])
        }
    }
    }

    public func addPoly(a: Poly) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let aCoeffs: Array<Int64> = a.coeffs
    for (i in 0..DilithiumN) {
        thisCoeffs[i] += aCoeffs[i]
    }
    }

    public func reduce() {
    let thisCoeffs: Array<Int64> = this.coeffs
    for (i in 0..DilithiumN) {
        thisCoeffs[i] = Reduce.reduce32(thisCoeffs[i])
    }
    }

    public func invNttToMont() {
    Ntt.invNttToMont(this.coeffs)
    }

    public func conditionalAddQ() {
    let thisCoeffs: Array<Int64> = this.coeffs
    for (i in 0..DilithiumN) {
        thisCoeffs[i] = Reduce.conditionalAddQ(thisCoeffs[i])
    }
    }

    public func power2Round(a: Poly) {
    Rounding.power2RoundAll(this.coeffs, a.coeffs)
    }

    public func polyt1Pack(): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(MLDSAEngine.DilithiumPolyT1PackedBytes)
    for (i in 0..DilithiumN / 4) {
        out[5 * i + 0] = (byte)(this.coeffs[4 * i + 0] >> 0)
        out[5 * i + 1] = (byte)((this.coeffs[4 * i + 0] >> 8) | (this.coeffs[4 * i + 1] << 2))
        out[5 * i + 2] = (byte)((this.coeffs[4 * i + 1] >> 6) | (this.coeffs[4 * i + 2] << 4))
        out[5 * i + 3] = (byte)((this.coeffs[4 * i + 2] >> 4) | (this.coeffs[4 * i + 3] << 6))
        out[5 * i + 4] = (byte)(this.coeffs[4 * i + 3] >> 2)
    }
    return out
    }

    public func polyt1Unpack(a: Array<Int8>) {
    let c: Array<Int64> = this.coeffs
    for (i in 0..DilithiumN / 4) {
        c[4 * i + 0] = (((a[5 * i + 0] & 0xFF) >> 0) | ((a[5 * i + 1] & 0xFF) << 8)) & 0x3FF
        c[4 * i + 1] = (((a[5 * i + 1] & 0xFF) >> 2) | ((a[5 * i + 2] & 0xFF) << 6)) & 0x3FF
        c[4 * i + 2] = (((a[5 * i + 2] & 0xFF) >> 4) | ((a[5 * i + 3] & 0xFF) << 4)) & 0x3FF
        c[4 * i + 3] = (((a[5 * i + 3] & 0xFF) >> 6) | ((a[5 * i + 4] & 0xFF) << 2)) & 0x3FF
    }
    }

    public func polyEtaPack(out: Array<Int8>, outOff: Int64): Array<Int8> {
    let c: Array<Int64> = this.coeffs
    let eta: Int64 = engine.getDilithiumEta()
    let t: Array<Int8> = Array<Int8>(8)
    if (eta == 2)        {
            for (int i = 0; i < DilithiumN / 8; ++i)
            {
                t[0] = (byte)(eta - c[8 * i + 0]);
                t[1] = (byte)(eta - c[8 * i + 1]);
                t[2] = (byte)(eta - c[8 * i + 2]);
                t[3] = (byte)(eta - c[8 * i + 3]);
                t[4] = (byte)(eta - c[8 * i + 4]);
                t[5] = (byte)(eta - c[8 * i + 5]);
                t[6] = (byte)(eta - c[8 * i + 6]);
                t[7] = (byte)(eta - c[8 * i + 7]);

                out[outOff + 3 * i + 0] = (byte)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
                out[outOff + 3 * i + 1] = (byte)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
                out[outOff + 3 * i + 2] = (byte)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5)) {
        ;
            }
    }
    else if (eta == 4)        {
            for (int i = 0; i < DilithiumN / 2; ++i)
            {
                t[0] = (byte)(eta - c[2 * i + 0]);
                t[1] = (byte)(eta - c[2 * i + 1]);
                out[outOff + i] = (byte)(t[0] | t[1] << 4);
            }
        }
    else        {
            throw new RuntimeException("Eta needs to be 2 or 4!");
        }
    return out
    }

    public func polyEtaUnpack(a: Array<Int8>, aOff: Int64) {
    let c: Array<Int64> = this.coeffs
    let eta: Int64 = engine.getDilithiumEta()
    if (eta == 2)        {
            for (int i = 0; i < DilithiumN / 8; ++i)
            {
                int base = aOff + 3 * i;
                c[8 * i + 0] = (((a[base + 0] & 0xFF) >> 0)) & 7;
                c[8 * i + 1] = (((a[base + 0] & 0xFF) >> 3)) & 7;
                c[8 * i + 2] = ((a[base + 0] & 0xFF) >> 6) | ((a[base + 1] & 0xFF) << 2) & 7;
                c[8 * i + 3] = (((a[base + 1] & 0xFF) >> 1)) & 7;
                c[8 * i + 4] = (((a[base + 1] & 0xFF) >> 4)) & 7;
                c[8 * i + 5] = ((a[base + 1] & 0xFF) >> 7) | ((a[base + 2] & 0xFF) << 1) & 7;
                c[8 * i + 6] = (((a[base + 2] & 0xFF) >> 2)) & 7;
                c[8 * i + 7] = (((a[base + 2] & 0xFF) >> 5)) {
        & 7;

                c[8 * i + 0] = eta - c[8 * i + 0];
                c[8 * i + 1] = eta - c[8 * i + 1];
                c[8 * i + 2] = eta - c[8 * i + 2];
                c[8 * i + 3] = eta - c[8 * i + 3];
                c[8 * i + 4] = eta - c[8 * i + 4];
                c[8 * i + 5] = eta - c[8 * i + 5];
                c[8 * i + 6] = eta - c[8 * i + 6];
                c[8 * i + 7] = eta - c[8 * i + 7];
            }
    }
    else if (eta == 4)        {
            for (int i = 0; i < DilithiumN / 2; ++i)
            {
                c[2 * i + 0] = a[aOff + i] & 0x0F;
                c[2 * i + 1] = (a[aOff + i] & 0xFF) >> 4;
                c[2 * i + 0] = eta - c[2 * i + 0];
                c[2 * i + 1] = eta - c[2 * i + 1];
            }
        }
    }

    public func polyt0Pack(out: Array<Int8>, outOff: Int64): Array<Int8> {
    let c: Array<Int64> = this.coeffs
    let t: Array<Int64> = Array<Int64>(8)
    for (i in 0..DilithiumN / 8) {
        t[0] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 0]
        t[1] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 1]
        t[2] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 2]
        t[3] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 3]
        t[4] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 4]
        t[5] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 5]
        t[6] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 6]
        t[7] = (1 << (MLDSAEngine.DilithiumD - 1)) - c[8 * i + 7]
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
    }
    return out
    }

    public func polyt0Unpack(a: Array<Int8>, aOff: Int64) {
    let c: Array<Int64> = this.coeffs
    let bias: Int64 = 1 << (MLDSAEngine.DilithiumD - 1)
    for (i in 0..DilithiumN / 8) {
        let base: Int64 = aOff + 13 * i
        c[8 * i + 0] = (                (a[base + 0] & 0xFF) |                    ((a[base + 1] & 0xFF) << 8)                ) & 0x1FFF
        c[8 * i + 1] = (                (((a[base + 1] & 0xFF) >> 5) |                    ((a[base + 2] & 0xFF) << 3)) |                    ((a[base + 3] & 0xFF) << 11)                ) & 0x1FFF
        c[8 * i + 2] = (                (((a[base + 3] & 0xFF) >> 2) |                    ((a[base + 4] & 0xFF) << 6))                ) & 0x1FFF
        c[8 * i + 3] = (                (((a[base + 4] & 0xFF) >> 7) |                    ((a[base + 5] & 0xFF) << 1)) |                    ((a[base + 6] & 0xFF) << 9)                ) & 0x1FFF
        c[8 * i + 4] = (                (((a[base + 6] & 0xFF) >> 4) |                    ((a[base + 7] & 0xFF) << 4)) |                    ((a[base + 8] & 0xFF) << 12)                ) & 0x1FFF
        c[8 * i + 5] = (                (((a[base + 8] & 0xFF) >> 1) |                    ((a[base + 9] & 0xFF) << 7))                ) & 0x1FFF
        c[8 * i + 6] = (                (((a[base + 9] & 0xFF) >> 6) |                    ((a[base + 10] & 0xFF) << 2)) |                    ((a[base + 11] & 0xFF) << 10)                ) & 0x1FFF
        c[8 * i + 7] = (                ((a[base + 11] & 0xFF) >> 3 |                    ((a[base + 12] & 0xFF) << 5))                ) & 0x1FFF
        c[8 * i + 0] = bias - c[8 * i + 0]
        c[8 * i + 1] = bias - c[8 * i + 1]
        c[8 * i + 2] = bias - c[8 * i + 2]
        c[8 * i + 3] = bias - c[8 * i + 3]
        c[8 * i + 4] = bias - c[8 * i + 4]
        c[8 * i + 5] = bias - c[8 * i + 5]
        c[8 * i + 6] = bias - c[8 * i + 6]
        c[8 * i + 7] = bias - c[8 * i + 7]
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
    let c: Array<Int64> = this.coeffs
    let gamma1: Int64 = engine.getDilithiumGamma1()
    if (gamma1 == (1 << 17))        {
            for (int i = 0; i < DilithiumN / 4; ++i)
            {
                c[4 * i + 0] = (
                    (((a[9 * i + 0] & 0xFF)) |
                        ((a[9 * i + 1] & 0xFF) << 8)) |
                        ((a[9 * i + 2] & 0xFF) << 16)
                    ) & 0x3FFFF;
                c[4 * i + 1] = (
                    (((a[9 * i + 2] & 0xFF) >> 2) |
                        ((a[9 * i + 3] & 0xFF) << 6)) |
                        ((a[9 * i + 4] & 0xFF) << 14)
                    ) & 0x3FFFF;
                c[4 * i + 2] = (
                    (((a[9 * i + 4] & 0xFF) >> 4) |
                        ((a[9 * i + 5] & 0xFF) << 4)) |
                        ((a[9 * i + 6] & 0xFF) << 12)
                    ) & 0x3FFFF;
                c[4 * i + 3] = (
                    (((a[9 * i + 6] & 0xFF) >> 6) |
                        ((a[9 * i + 7] & 0xFF) << 2)) |
                        ((a[9 * i + 8] & 0xFF) << 10)) {
        & 0x3FFFF;

                c[4 * i + 0] = gamma1 - c[4 * i + 0];
                c[4 * i + 1] = gamma1 - c[4 * i + 1];
                c[4 * i + 2] = gamma1 - c[4 * i + 2];
                c[4 * i + 3] = gamma1 - c[4 * i + 3];
            }
    }
    else if (gamma1 == (1 << 19))        {
            for (int i = 0; i < DilithiumN / 2; ++i)
            {
                c[2 * i + 0] = (
                    (((a[5 * i + 0] & 0xFF)) |
                        ((a[5 * i + 1] & 0xFF) << 8)) |
                        ((a[5 * i + 2] & 0xFF) << 16)
                    ) & 0xFFFFF;
                c[2 * i + 1] = (
                    (((a[5 * i + 2] & 0xFF) >> 4) |
                        ((a[5 * i + 3] & 0xFF) << 4)) |
                        ((a[5 * i + 4] & 0xFF) << 12)
                    ) & 0xFFFFF;

                c[2 * i + 0] = gamma1 - c[2 * i + 0];
                c[2 * i + 1] = gamma1 - c[2 * i + 1];
            }
        }
    else        {
            throw new RuntimeException("Wrong Dilithiumn Gamma1!");
        }
    }

    public func decompose(a: Poly) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let aCoeffs: Array<Int64> = a.coeffs
    let gamma2: Int64 = engine.getDilithiumGamma2()
    for (i in 0..DilithiumN) {
        let packed: Int64 = Rounding.decompose(thisCoeffs[i], gamma2)
        aCoeffs[i] = (int)(packed >> 32)
        thisCoeffs[i] = (int)packed
    }
    }

    public func challenge(seed: Array<Int8>, seedOff: Int64, seedLen: Int64) {
    let c: Array<Int64> = this.coeffs
    let b: Int64 = 0, pos
    var signs: Int64
    let buf: Array<Int8> = Array<Int8>(symmetric.stream256BlockBytes)
    let shake256Digest: SHAKEDigest = SHAKEDigest(256)
    shake256Digest.update(seed, seedOff, seedLen)
    shake256Digest.doOutput(buf, 0, symmetric.stream256BlockBytes)
    signs = 0L
    for (i in 0..8) {
        signs |= (long)(buf[i] & 0xFF) << 8 * i
    }
    pos = 8
    for (i in 0..DilithiumN) {
        c[i] = 0
    }
    for (i in 0..DilithiumN) {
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
        c[i] = c[b]
        c[b] = (int)(1 - 2 * (signs & 1))
        signs = signs >> 1
    }
    }

    public func checkNorm(B: Int64): Bool {
    if (B > (MLDSAEngine.DilithiumQ - 1) / 8) {
        return true
    }
    let c: Array<Int64> = this.coeffs
    for (i in 0..DilithiumN) {
        // Constant-time: abs(ci) is computed branchlessly so a secret coefficient's
            // sign never leaks (FIPS 204 / poly_chknorm). The >= B test below may branch —
            // it only reveals the rejection event, which the abort loop leaks anyway — but
            // the abs above must stay branchless. Do not replace with a ternary or Math.abs.
            int ci = c[i];
            int t = ci >> 31;
            t = ci - (t & 2 * ci);

            if (t >= B)
            {
                return true;
            }
        }
        return false;
    }
    }

    public func subtract(inpPoly: Poly) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let inCoeffs: Array<Int64> = inpPoly.coeffs
    for (i in 0..DilithiumN) {
        thisCoeffs[i] -= inCoeffs[i]
    }
    }

    public func polyMakeHint(a0: Poly, a1: Poly): Int64 {
    let thisCoeffs: Array<Int64> = this.coeffs
    let a0Coeffs: Array<Int64> = a0.coeffs
    let a1Coeffs: Array<Int64> = a1.coeffs
    let s: Int64 = 0
    for (i in 0..DilithiumN) {
        let h: Int64 = Rounding.makeHint(a0Coeffs[i], a1Coeffs[i], engine)
        thisCoeffs[i] = h
        s += h
    }
    return s
    }

    public func polyUseHint(a: Poly, h: Poly) {
    let thisCoeffs: Array<Int64> = this.coeffs
    let aCoeffs: Array<Int64> = a.coeffs
    let hCoeffs: Array<Int64> = h.coeffs
    let gamma2: Int64 = engine.getDilithiumGamma2()
    for (i in 0..DilithiumN) {
        thisCoeffs[i] = Rounding.useHint(aCoeffs[i], hCoeffs[i], gamma2)
    }
    }

    public func zPack(z: Array<Int8>, zOff: Int64) {
    let c: Array<Int64> = this.coeffs
    let gamma1: Int64 = engine.getDilithiumGamma1()
    if (gamma1 == (1 << 17))        {
            for (int i = 0; i < DilithiumN / 4; ++i)
            {
                int t0 = gamma1 - c[4 * i + 0];
                int t1 = gamma1 - c[4 * i + 1];
                int t2 = gamma1 - c[4 * i + 2];
                int t3 = gamma1 - c[4 * i + 3];

                z[zOff + 9 * i + 0] = (byte)t0;
                z[zOff + 9 * i + 1] = (byte)(t0 >> 8);
                z[zOff + 9 * i + 2] = (byte)((byte)(t0 >> 16) | (t1 << 2));
                z[zOff + 9 * i + 3] = (byte)(t1 >> 6);
                z[zOff + 9 * i + 4] = (byte)((byte)(t1 >> 14) | (t2 << 4));
                z[zOff + 9 * i + 5] = (byte)(t2 >> 4);
                z[zOff + 9 * i + 6] = (byte)((byte)(t2 >> 12) | (t3 << 6));
                z[zOff + 9 * i + 7] = (byte)(t3 >> 2);
                z[zOff + 9 * i + 8] = (byte)(t3 >> 10) {
        ;
            }
    }
    else if (gamma1 == (1 << 19))        {
            for (int i = 0; i < DilithiumN / 2; ++i)
            {
                int t0 = gamma1 - c[2 * i + 0];
                int t1 = gamma1 - c[2 * i + 1];

                z[zOff + 5 * i + 0] = (byte)t0;
                z[zOff + 5 * i + 1] = (byte)(t0 >> 8);
                z[zOff + 5 * i + 2] = (byte)((byte)(t0 >> 16) | (t1 << 4));
                z[zOff + 5 * i + 3] = (byte)(t1 >> 4);
                z[zOff + 5 * i + 4] = (byte)(t1 >> 12);
            }
        }
    else        {
            throw new RuntimeException("Wrong Dilithium Gamma1!");
        }
    }

    public func shiftLeft() {
    let c: Array<Int64> = this.coeffs
    for (i in 0..DilithiumN) {
        c[i] <<= MLDSAEngine.DilithiumD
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