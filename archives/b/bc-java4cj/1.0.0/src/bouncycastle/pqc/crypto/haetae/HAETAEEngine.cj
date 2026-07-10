// HAETAEEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAEEngine
// 模块: bouncycastle::pqc::crypto::haetae

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays

class HAETAEEngine {

    public func polymatkm_expand_matA(matA: Array<Array<Array<Int64>>>, rho: Array<Int8>) {
    for (i in 0..params.getK()) {
        for (j in 0..params.getM()) {
            poly_uniform(matA[i][j], rho, (short)((i << 8) + j))
        }
    }
    }

    public func poly_uniform(a: Array<Int64>, seed: Array<Int8>, nonce: Int16) {
    // Initialize SHAKE-128 with seed and nonce
    nd nonce        SHAKEDigest shake = new SHAKEDigest(128)
    shake.update(seed, 0, HAETAEParameters.SEED_BYTES)
    // nonce as 2 bytes little-endian
    e-endian        shake.update((byte)(nonce & 0xFF))
    shake.update((byte)((nonce >> 8) & 0xFF))
    // Buffer to hold one block plus leftover bytes
    ver bytes        byte[] buf = new byte[SHAKE128_RATE + 2]
    let bufPos: Int64 = 0
    let bufLen: Int64 = 0
    let ctr: Int64 = 0
    while (ctr < HAETAEParameters.N)        {
            // If not enough bytes for next coefficient, refill buffer
            if (bufLen - bufPos < 2)
            {
                // Move remaining bytes to start of buffer
                int rem = bufLen - bufPos;
                if (rem > 0)
                {
                    Array::copyOf(buf,  rem);
                }
                // Squeeze one full block (SHAKE128_RATE bytes) after the remainder
                shake.doOutput(buf, rem, SHAKE128_RATE);
                bufPos = 0;
                bufLen = rem + SHAKE128_RATE;
            }

            // Read 16-bit little-endian value
            int t = (buf[bufPos++] & 0xFF) | ((buf[bufPos++] & 0xFF) << 8);
            if (t < HAETAEParameters.Q) {
        a[ctr++] = t
        }
    }
    }

    public func rej_uniform(a: Array<Int64>, start: Int64, len: Int64, buf: Array<Int8>, buflen: Int64): Int64 {
    let ctr: Int64 = 0
    let pos: Int64 = 0
    while (ctr < len && pos + 1 < buflen)        {
            int t = (buf[pos++] & 0xFF) | ((buf[pos++] & 0xFF) << 8);
            if (t < HAETAEParameters.Q) {
        a[start + ctr] = t
        ctr++
        }
    }
    return ctr
    }

    public func polyvecmk_expand_S(u: Array<Array<Int64>>, v: Array<Array<Int64>>, seed: Array<Int8>, nonce: Int16) {
    let n: Int64 = nonce & 0xFFFF
    for (i in 0..params.getM()) {
        poly_uniform_eta(u[i], seed, (short)n++)
    }
    for (i in 0..params.getK()) {
        poly_uniform_eta(v[i], seed, (short)n++)
    }
    }

    public func poly_uniform_eta(a: Array<Int64>, seed: Array<Int8>, nonce: Int16) {
    let shake: SHAKEDigest = SHAKEDigest(256)
    shake.update(seed, 0, HAETAEParameters.CRH_BYTES)
    shake.update((byte)(nonce & 0xFF))
    shake.update((byte)((nonce >> 8) & 0xFF))
    // Buffer large enough for one block plus leftover bytes
    ver bytes        byte[] buf = new byte[SHAKE256_RATE + 4]
    let bufPos: Int64 = 0
    let bufLen: Int64 = 0
    let ctr: Int64 = 0
    while (ctr < HAETAEParameters.N)        {
            // If buffer is empty or nearly exhausted, refill
            if (bufLen - bufPos < 1)
            {
                // Move any remaining bytes to the start
                int rem = bufLen - bufPos;
                if (rem > 0)
                {
                    Array::copyOf(buf,  rem);
                }
                // Squeeze one full block (SHAKE256_RATE bytes)
                shake.doOutput(buf, rem, SHAKE256_RATE);
                bufPos = 0;
                bufLen = rem + SHAKE256_RATE;
            }

            int t = buf[bufPos++] & 0xFF;
            if (t < 243)
            {
                // Process up to 5 coefficients from this byte
                // First coefficient
                a[ctr++] = mod3(t);
                if (ctr >= HAETAEParameters.N)
                {
                    break;
                }

                // Second coefficient
                int t2 = (t * 171) >>> 9;  // equivalent to (t * 171) >> 9
                a[ctr++] = mod3(t2);
                if (ctr >= HAETAEParameters.N)
                {
                    break;
                }

                // Third coefficient
                t2 = (t2 * 171) >>> 9;
                a[ctr++] = mod3_leq26(t2);
                if (ctr >= HAETAEParameters.N)
                {
                    break;
                }

                // Fourth coefficient
                t2 = (t2 * 171) >>> 9;
                a[ctr++] = mod3_leq8(t2);
                if (ctr >= HAETAEParameters.N)
                {
                    break;
                }

                // Fifth coefficient
                t2 = (t2 * 171) >>> 9;
                a[ctr++] = t2 - 3 * (t2 >>> 1) {
        }
    }
    }

    static public func mod3(t: Int64): Int64 {
    let r: Int64 = (t >>> 4) + (t & 0xF)
    r = (r >>> 2) + (r & 3)
    r = (r >>> 2) + (r & 3)
    r = (r >>> 2) + (r & 3)
    return r - 3 * (r >>> 1)
    }

    static public func mod3_leq26(t: Int64): Int64 {
    let r: Int64 = (t >>> 4) + (t & 0xF)
    r = (r >>> 2) + (r & 3)
    r = (r >>> 2) + (r & 3)
    return r - 3 * (r >>> 1)
    }

    static public func mod3_leq8(t: Int64): Int64 {
    let r: Int64 = (t >>> 2) + (t & 3)
    r = (r >>> 2) + (r & 3)
    return r - 3 * (r >>> 1)
    }

    static public func montgomeryReduce(a: Int64): Int64 {
    let t: Int64 = a * QINV.toInt64()
    // low 32 bits of a * QINV
    let tt: Int64 = a - ((long)t * HAETAEParameters.Q)
    return (tt >> 32).toInt64()
    }

    public func ntt(a: Array<Int64>) {
    let k: Int64 = 0, j
    var len = 128
    while (len > 0) {
        for (start in 0..HAETAEParameters.N) {
            let zeta: Int64 = ZETAS[++k]
            while (j < start + len) {
                let t: Int64 = montgomeryReduce((long)zeta * a[j + len])
                a[j + len] = a[j] - t
                a[j] = a[j] + t
                ++j
            }
        }
        len >>= 1
    }
    }

    public func polyNtt(a: Array<Int64>) {
    ntt(a)
    }

    public func polyvecmNtt(x: Array<Array<Int64>>) {
    for (i in 0..params.getM()) {
        polyNtt(x[i])
    }
    }

    public func polyveckNtt(x: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyNtt(x[i])
    }
    }

    public func polymatkmPointwiseMontgomery(t: Array<Array<Int64>>, mat: Array<Array<Array<Int64>>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyvecmPointwiseAccMontgomery(t[i], mat[i], v)
    }
    }

    public func polyvecmPointwiseAccMontgomery(w: Array<Int64>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    polyPointwiseMontgomery(w, u[0], v[0])
    for (j in 0..params.getM()) {
        polyAccPointwiseMontgomery(w, u[j], v[j])
    }
    }

    public func polyPointwiseMontgomery(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        c[i] = montgomeryReduce((long)a[i] * b[i])
    }
    }

    public func polyAccPointwiseMontgomery(w: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        w[i] += montgomeryReduce((long)a[i] * b[i])
    }
    }

    public func polyAdd(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        c[i] = a[i] + b[i]
    }
    }

    public func invnttTomont(a: Array<Int64>) {
    let k: Int64 = 256, j
    for (len in 0..HAETAEParameters.N) {
        for (start in 0..HAETAEParameters.N) {
            let zeta: Int64 = -ZETAS[--k]
            while (j < start + len) {
                let t: Int64 = a[j]
                a[j] = t + a[j + len]
                a[j + len] = t - a[j + len]
                a[j + len] = montgomeryReduce((long)zeta * a[j + len])
                j++
            }
        }
    }
    // Multiply by f = mont^2 / 256
    t^2 / 256        for (j = 0; j < HAETAEParameters.N; j++)        {
            a[j] = montgomeryReduce((long)F * a[j]);
        }
    }

    public func polyInvnttTomont(a: Array<Int64>) {
    invnttTomont(a)
    }

    public func polyveckInvnttTomont(x: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyInvnttTomont(x[i])
    }
    }

    public func polyveckAdd(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyAdd(w[i], u[i], v[i])
    }
    }

    public func polyveckFreeze(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyFreeze(v[i])
    }
    }

    public func polyFreeze(a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = freeze(a[i])
    }
    }

    public func freeze(a: Int64): Int64 {
    // t = (a * QREC) >> 32  (approximate division by Q)
    on by Q)        long t = ((long)a * QREC) >> 32;        long r = a - t * HAETAEParameters.Q;          // -2Q < r < 2Q        r += (r >> 31) & HAETAEParameters.DQ;         // 0 <= r < 2Q        r -= ~((r - HAETAEParameters.Q) >> 31) & HAETAEParameters.Q; // 0 <= r < Q        return (int)r
    }

    static public func decomposeVkPacked(a: Int64): Int64 {
    let low: Int64 = a & 1
    low -= (((a >> 1) & low) << 1)
    return (((long)((a - low) >> 1)) << 32) | (low & 0xFFFFFFFFL)
    }

    public func polyveckDecomposeVk(v0: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        let vi: Array<Int64> = v[i]
        let v0i: Array<Int64> = v0[i]
        for (j in 0..HAETAEParameters.N) {
            let packed: Int64 = decomposeVkPacked(vi[j])
            vi[j] = (int)(packed >>> 32)
            v0i[j] = (int)packed
        }
    }
    }

    public func polyveckSub(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polySub(w[i], u[i], v[i])
    }
    }

    public func polySub(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        c[i] = a[i] - b[i]
    }
    }

    static public func mulrnd16(x: Int64, y: Int64): Int64 {
    let r: Int64 = ((long)x * (long)y) + (1L << 15)
    return (r >> 16).toInt64()
    }

    static public func complexMulReal(a: ComplexFp32_16, b: ComplexFp32_16): Int64 {
    return mulrnd16(a.real, b.real) - mulrnd16(a.imag, b.imag)
    }

    static public func complexMulImag(a: ComplexFp32_16, b: ComplexFp32_16): Int64 {
    return mulrnd16(a.real, b.imag) + mulrnd16(a.imag, b.real)
    }

    static public func complexMul(r: ComplexFp32_16, x: ComplexFp32_16, y: ComplexFp32_16) {
    r.real = complexMulReal(x, y)
    r.imag = complexMulImag(x, y)
    }

    static public func complexFpSqabs(x: ComplexFp32_16): Int64 {
    return mulrnd16(x.real, x.real) + mulrnd16(x.imag, x.imag)
    }

    public func fftInitAndBitrev(r: Array<ComplexFp32_16>, x: Array<Int64>) {
    for (i in 0..FFT_N) {
        let invI: Int64 = brv8[i]
        // placeholder – actual bit‑reversal may differ
        let c: Int64 = x[i]
        // polynomial coefficient
        r[invI].real = c * roots[i].real
        r[invI].imag = c * roots[i].imag
    }
    }

    public func fft(data: Array<ComplexFp32_16>) {
    for (r in 0..= FFT_LOGN) {
        let m: Int64 = 1 << r
        let md2: Int64 = m >>> 1
        for (n in 0..FFT_N) {
            for (k in 0..md2) {
                let even: Int64 = n + k
                let odd: Int64 = even + md2
                let twid: Int64 = k << (FFT_LOGN - r + 1)
                let u: ComplexFp32_16 = ComplexFp32_16(data[even].real, data[even].imag)
                let t: ComplexFp32_16 = ComplexFp32_16()
                complexMul(t, roots[twid], data[odd])
                //                    System.out.print("r: "+ r + " n: "+ n + " k: "+ k+ " even: "+ even + " odd: "+ odd +
                //                        " data[" +even+"]: "+data[even].real + " "+data[even].imag + " data[" +odd+"]: "+data[odd].real + " "+data[odd].imag +
                //                        "roots[" +twid+"]: "+ roots[twid].real + " "+ roots[twid].imag);
                data[even].real = u.real + t.real
                data[even].imag = u.imag + t.imag
                data[odd].real = u.real - t.real
                data[odd].imag = u.imag - t.imag
                //System.out.println(" data[" +even+"]: "+data[even].real + " "+data[even].imag + " data[" +odd+"]: "+data[odd].real + " "+data[odd].imag);
            }
        }
    }
    }

    static public func minmaxPacked(a: Int64, b: Int64): Int64 {
    let ab: Int64 = b ^ a
    let c: Int64 = b - a
    c ^= ab & (c ^ b)
    c >>= 31
    c &= ab
    return ((long)(b ^ c) << 32) | ((a ^ c) & 0xFFFFFFFFL)
    }

    public func polyvecmkSkSingularValue(s1: Array<Array<Int64>>, s2: Array<Array<Int64>>): Int64 {
    let input: Array<ComplexFp32_16> = Array<ComplexFp32_16>(FFT_N)
    for (i in 0..FFT_N) {
        input[i] = new ComplexFp32_16()
    }
    let sum: Array<Int64> = Array<Int64>(HAETAEParameters.N)
    let tau: Int64 = params.getTau()
    let bestmSize: Int64 = HAETAEParameters.N / tau + 1
    let bestm: Array<Int64> = Array<Int64>(bestmSize)
    // Process s1 (M polynomials)
    ynomials)        for (int i = 0
    i < params.getM()
    i++)        {
            fftInitAndBitrev(input, s1[i]);
            fft(input);
            for (int j = 0; j < HAETAEParameters.N; j++)
            {
                sum[j] += complexFpSqabs(input[j]);
            }
        }
    // Process s2 (K polynomials)
    ynomials)        for (int i = 0; i < params.getK(); i++)        {
            fftInitAndBitrev(input, s2[i]);
            fft(input);
            for (int j = 0; j < HAETAEParameters.N; j++)
            {
                sum[j] += complexFpSqabs(input[j]);
            }
        }
    // Compute bestm (maximum of subsets of size tau)
    size tau)        Array::copyOf(sum,  bestmSize);        for (int i = bestmSize; i < HAETAEParameters.N; i++)        {
            int val = sum[i];
            for (int j = 0; j < bestmSize; j++)
            {
                long packed = minmaxPacked(val, bestm[j]);
                val = (int)packed;
                bestm[j] = (int)(packed >>> 32);
            }
        }
    // Find minimum among bestm
    ong bestm        int min = bestm[0];        for (int i = 1; i < bestmSize; i++)        {
            min = (int)minmaxPacked(min, bestm[i]);
        }
    // Multiply by appropriate factor and accumulate result
    te result        long res = 0;        int nModTau = HAETAEParameters.N % tau;        for (int i = 0; i < bestmSize; i++)        {
            // fac = (min != bestm[i]) ? tau : nModTau
            int diff = min - bestm[i];
            int fac = (diff >> 31);               // all ones if bestm[i] != min
            fac = (fac & tau) | ((~fac) & nModTau);

            int val = bestm[i] + 0x10200;          // add bias and prepare rounding
            val >>= 10;                            // round off 10 bits
            val *= fac;
            res += val;
        }
    return (res + (1L << 5)) >> 6;            // final rounding
    }

    public func packVk(vk: Array<Int8>, b: Array<Array<Int64>>, seed: Array<Int8>) {
    Array::copyOf(seed,  HAETAEParameters.SEED_BYTES)
    let offset: Int64 = HAETAEParameters.SEED_BYTES
    let polyqPackedBytes: Int64 = params.getPolyqPackedBytes()
    for (i in 0..params.getK()) {
        packPolyQ(vk, offset + i * polyqPackedBytes, b[i])
    }
    }

    public func packPolyQ(r: Array<Int8>, offset: Int64, a: Array<Int64>) {
    if (params == HAETAEParameters.haetae5)        {
            // Mode 5: simple 2 bytes per coefficient (16 bits)
            for (int i = 0; i < HAETAEParameters.N; i++)
            {
                int coeff = a[i];
                r[offset + 2 * i] = (byte)(coeff & 0xFF);
                r[offset + 2 * i + 1] = (byte)((coeff >> 8) & 0xFF) {
        ;
            }
    }
    else        {
            // Mode 2 & 3: compress 8 coefficients into 15 bytes
            for (int i = 0; i < (HAETAEParameters.N >> 3); i++)
            {
                int bIdx = offset + 15 * i;
                int dIdx = 8 * i;

                int c0 = a[dIdx];
                int c1 = a[dIdx + 1];
                int c2 = a[dIdx + 2];
                int c3 = a[dIdx + 3];
                int c4 = a[dIdx + 4];
                int c5 = a[dIdx + 5];
                int c6 = a[dIdx + 6];
                int c7 = a[dIdx + 7];

                r[bIdx] = (byte)(c0 & 0xFF);
                r[bIdx + 1] = (byte)(((c0 >> 8) & 0x7F) | ((c1 & 0x01) << 7));
                r[bIdx + 2] = (byte)((c1 >> 1) & 0xFF);
                r[bIdx + 3] = (byte)(((c1 >> 9) & 0x3F) | ((c2 & 0x03) << 6));
                r[bIdx + 4] = (byte)((c2 >> 2) & 0xFF);
                r[bIdx + 5] = (byte)(((c2 >> 10) & 0x1F) | ((c3 & 0x07) << 5));
                r[bIdx + 6] = (byte)((c3 >> 3) & 0xFF);
                r[bIdx + 7] = (byte)(((c3 >> 11) & 0x0F) | ((c4 & 0x0F) << 4));
                r[bIdx + 8] = (byte)((c4 >> 4) & 0xFF);
                r[bIdx + 9] = (byte)(((c4 >> 12) & 0x07) | ((c5 & 0x1F) << 3));
                r[bIdx + 10] = (byte)((c5 >> 5) & 0xFF);
                r[bIdx + 11] = (byte)(((c5 >> 13) & 0x03) | ((c6 & 0x3F) << 2));
                r[bIdx + 12] = (byte)((c6 >> 6) & 0xFF);
                r[bIdx + 13] = (byte)(((c6 >> 14) & 0x01) | ((c7 & 0x7F) << 1));
                r[bIdx + 14] = (byte)((c7 >> 7) & 0xFF);
            }
        }
    }

    public func packSk(sk: Array<Int8>, vk: Array<Int8>, s0: Array<Array<Int64>>, s1: Array<Array<Int64>>, key: Array<Int8>) {
    // Copy public key first
    ey first        Array::copyOf(vk,  params.getPublicKeyBytes())
    let offset: Int64 = params.getPublicKeyBytes()
    // Pack s0 (M polynomials) with eta packing
    a packing        int polyEtaPackedBytes = HAETAEParameters.POLYETA_PACKED_BYTES
    for (i in 0..params.getM()) {
        packPolyEta(sk, offset + i * polyEtaPackedBytes, s0[i])
    }
    offset += params.getM() * polyEtaPackedBytes
    // Pack s1 (K polynomials) with eta or 2*eta packing
    a packing        if (params == HAETAEParameters.haetae2 || params == HAETAEParameters.haetae3)        {
            int poly2EtaPackedBytes = params.getPoly2etaPackedBytes();
            for (int i = 0; i < params.getK(); i++)
            {
                packPoly2Eta(sk, offset + i * poly2EtaPackedBytes, s1[i]);
            }
            offset += params.getK() * poly2EtaPackedBytes;
        }
    else        { // haetae5
            for (int i = 0; i < params.getK(); i++)
            {
                packPolyEta(sk, offset + i * polyEtaPackedBytes, s1[i]);
            }
            offset += params.getK() * polyEtaPackedBytes;
        }
    // Copy the key seed
    key seed        Array::copyOf(key,  HAETAEParameters.SEED_BYTES)
    }

    public func packPolyEta(r: Array<Int8>, offset: Int64, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N / 4) {
        let t0: Int64 = HAETAEParameters.ETA - a[4 * i]
        let t1: Int64 = HAETAEParameters.ETA - a[4 * i + 1]
        let t2: Int64 = HAETAEParameters.ETA - a[4 * i + 2]
        let t3: Int64 = HAETAEParameters.ETA - a[4 * i + 3]
        r[offset + i] = (byte)(t0 | (t1 << 2) | (t2 << 4) | (t3 << 6))
    }
    }

    public func packPoly2Eta(r: Array<Int8>, offset: Int64, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N / 8) {
        let t0: Int64 = 2 * HAETAEParameters.ETA - a[8 * i]
        let t1: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 1]
        let t2: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 2]
        let t3: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 3]
        let t4: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 4]
        let t5: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 5]
        let t6: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 6]
        let t7: Int64 = 2 * HAETAEParameters.ETA - a[8 * i + 7]
        let idx: Int64 = offset + 3 * i
        r[idx] = (byte)(t0 | (t1 << 3) | (t2 << 6))
        r[idx + 1] = (byte)((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7))
        r[idx + 2] = (byte)((t5 >> 1) | (t6 << 2) | (t7 << 5))
    }
    }

    public func cryptoSignKeypairInternal(vk: Array<Int8>, sk: Array<Int8>, seed: Array<Int8>): Int64 {
    // Buffers for derived seeds
    ed seeds        byte[] seedbuf = new byte[2 * HAETAEParameters.SEED_BYTES + HAETAEParameters.CRH_BYTES]
    let counter: Int16 = 0
    // Copy initial seed to seedbuf
    o seedbuf        Array::copyOf(seed,  HAETAEParameters.SEED_BYTES)
    // Sample seeds using SHAKE-256 (absorb once, then squeeze)
    // Finalize and squeeze
    // Actually, we need to call doOutput properly. Let's implement xof256_absorb_once.
    // For simplicity, we'll use a helper method.
    // Expand matrix A (K x M) from rhoprime
    // Secret vectors
    squeeze)        SHAKEDigest shake256 = new SHAKEDigest(256);        shake256.update(seedbuf, 0, HAETAEParameters.SEED_BYTES); squeeze        shake256.doFinal(seedbuf, 0, seedbuf.size);rb_once. method.        byte[] rhoprime = new byte[HAETAEParameters.SEED_BYTES];        byte[] sigma = new byte[HAETAEParameters.CRH_BYTES];        byte[] key = new byte[HAETAEParameters.SEED_BYTES];        Array::copyOf(seedbuf,  HAETAEParameters.SEED_BYTES);        Array::copyOf(seedbuf,  HAETAEParameters.CRH_BYTES);        Array::copyOf(seedbuf,  HAETAEParameters.SEED_BYTES); rhoprime        int[][][] A = new int[params.getK()][params.getM()][HAETAEParameters.N];        polymatkm_expand_matA(A, rhoprime);t vectors        int[][] s1 = new int[params.getM()][HAETAEParameters.N];        int[][] s2 = new int[params.getK()][HAETAEParameters.N];        int[][] b = new int[params.getK()][HAETAEParameters.N];        if (params == HAETAEParameters.haetae2 || params == HAETAEParameters.haetae3)        {
            // For modes 2 and 3, expand additional vector a
            int[][] a = new int[params.getK()][HAETAEParameters.N];
            polyveckExpandVecA(a, rhoprime);

            long squaredSingularValue;
            do
            {
                // Sample secret vectors s1 and s2
                polyvecmk_expand_S(s1, s2, sigma, counter);
                counter += (short)(params.getM() + params.getK());

                // s1hat = NTT(s1)
                int[][] s1hat = deepCopy(s1);
                polyvecmNtt(s1hat);

                // b = A * s1hat (pointwise in Montgomery domain)
                polymatkmPointwiseMontgomery(b, A, s1hat);

                // Inverse NTT + to Montgomery
                polyveckInvnttTomont(b);

                // b = b + s2
                polyveckAdd(b, b, s2);
                // b = b + a
                polyveckAdd(b, b, a);
                // Freeze (reduce mod Q)
                polyveckFreeze(b);

                // Decompose: b0 = low bits, b = high bits
                int[][] b0 = new int[params.getK()][HAETAEParameters.N];
                polyveckDecomposeVk(b0, b);

                // s2 = s2 - b0
                polyveckSub(s2, s2, b0);

                // Compute singular value and check
                squaredSingularValue = polyvecmkSkSingularValue(s1, s2);

                //stdout.println("counter: " + counter + " b[0][0]: " + b[0][0] + " " + squaredSingularValue);
            }
            while (squaredSingularValue > params.getGamma() * params.getGamma() * HAETAEParameters.N);

        }
    else        { // haetae5
            long squaredSingularValue;
            do
            {
                polyvecmk_expand_S(s1, s2, sigma, counter);
                counter += params.getM() + params.getK();

                squaredSingularValue = polyvecmkSkSingularValue(s1, s2);
            }
            while (squaredSingularValue > params.getGamma() * params.getGamma() * HAETAEParameters.N);

            // b = A * NTT(s1) + NTT(s2)   (in Montgomery domain)
            // deep-copy: cloning the outer array would alias each row's int[]
            // with s1/s2, and the NTT below would corrupt the secret key.
            int[][] s1hat = deepCopy(s1);
            int[][] s2hat = deepCopy(s2);
            polyvecmNtt(s1hat);
            polyveckNtt(s2hat);

            polymatkmPointwiseMontgomery(b, A, s1hat);
            polyveckFromMontgomery(b);        // convert from Montgomery to normal
            polyveckAdd(b, b, s2hat);
            polyveckDoubleNegate(b);          // b = -2 * b
            polyveckCaddQ(b);                 // conditional add Q to make positive
        }

        // Pack keys
        packVk(vk, b, rhoprime);
        packSk(sk, vk, s1, s2, key);

        return 0
    }

    public func polyveckExpandVecA(v: Array<Array<Int64>>, seed: Array<Int8>) {
    let nonce: Int16 = ((params.getK() << 8) + params.getM()).toInt16()
    for (i in 0..params.getK()) {
        poly_uniform(v[i], seed, (short)(nonce + i))
    }
    }

    public func polyveckFromMontgomery(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] = montgomeryReduce((long)v[i][j] * MONTSQ)
        }
    }
    }

    public func polyveckDoubleNegate(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] = montgomeryReduce((long)v[i][j] * MONT * -2)
        }
    }
    }

    public func polyveckCaddQ(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] = caddq(v[i][j])
        }
    }
    }

    static public func caddq(a: Int64): Int64 {
    a += (a >> 31) & HAETAEParameters.Q
    return a
    }

    public func unpackPolyQ(r: Array<Int64>, a: Array<Int8>, offset: Int64) {
    if (params == HAETAEParameters.haetae5)        {
            // Mode 5: 2 bytes per coefficient
            for (int i = 0; i < HAETAEParameters.N; i++)
            {
                int lo = a[offset + 2 * i] & 0xFF;
                int hi = a[offset + 2 * i + 1] & 0xFF;
                r[i] = (lo | (hi << 8)) {
        & 0xFFFF;
            }
    }
    else        {
            // Modes 2 & 3: 8 coefficients in 15 bytes
            for (int i = 0; i < (HAETAEParameters.N >> 3); i++)
            {
                int bIdx = offset + 15 * i;
                int dIdx = 8 * i;

                r[dIdx] = (a[bIdx] & 0xFF) | ((a[bIdx + 1] & 0x7F) << 8);
                r[dIdx + 1] = ((a[bIdx + 1] >> 7) & 0x01) |
                    ((a[bIdx + 2] & 0xFF) << 1) |
                    ((a[bIdx + 3] & 0x3F) << 9);
                r[dIdx + 2] = ((a[bIdx + 3] >> 6) & 0x03) |
                    ((a[bIdx + 4] & 0xFF) << 2) |
                    ((a[bIdx + 5] & 0x1F) << 10);
                r[dIdx + 3] = ((a[bIdx + 5] >> 5) & 0x07) |
                    ((a[bIdx + 6] & 0xFF) << 3) |
                    ((a[bIdx + 7] & 0x0F) << 11);
                r[dIdx + 4] = ((a[bIdx + 7] >> 4) & 0x0F) |
                    ((a[bIdx + 8] & 0xFF) << 4) |
                    ((a[bIdx + 9] & 0x07) << 12);
                r[dIdx + 5] = ((a[bIdx + 9] >> 3) & 0x1F) |
                    ((a[bIdx + 10] & 0xFF) << 5) |
                    ((a[bIdx + 11] & 0x03) << 13);
                r[dIdx + 6] = ((a[bIdx + 11] >> 2) & 0x3F) |
                    ((a[bIdx + 12] & 0xFF) << 6) |
                    ((a[bIdx + 13] & 0x01) << 14);
                r[dIdx + 7] = ((a[bIdx + 13] >> 1) & 0x7F) |
                    ((a[bIdx + 14] & 0xFF) << 7);
            }
        }
    }

    public func unpackVk(A: Array<Array<Array<Int64>>>, vk: Array<Int8>) {
    // Extract seed and packed b from vk
    from vk        byte[] seed = new byte[HAETAEParameters.SEED_BYTES]
    Array::copyOf(vk,  HAETAEParameters.SEED_BYTES)
    int[][] b = new int[params.getK()][HAETAEParameters.N]
    let offset: Int64 = HAETAEParameters.SEED_BYTES
    let polyqPackedBytes: Int64 = params.getPolyqPackedBytes()
    for (i in 0..params.getK()) {
        unpackPolyQ(b[i], vk, offset + i * polyqPackedBytes)
    }
    // Expand A' = PRG(seed) for columns 1..L-1
    ns 1..L-1        polymatklExpandMatA(A, seed)
    polymatklDouble(A)
    // multiply all but first column by 2
    // Adjust first column b based on mode
    d on mode        if (params == HAETAEParameters.haetae2 || params == HAETAEParameters.haetae3)        {
            // a = expand vector a (size K)
            int[][] a = new int[params.getK()][HAETAEParameters.N];
            polyveckExpandVecA(a, seed);
            // b = a - 2*b  (since b was doubled first)
            polyveckDouble(b);
            polyveckSub(b, a, b);
            polyveckDouble(b);
            polyveckNtt(b);
        }
    // Set first column of A to b
    of A to b        for (int i = 0; i < params.getK(); i++)        {
            A[i][0] = b[i];
        }
    }

    public func polymatklExpandMatA(A: Array<Array<Array<Int64>>>, seed: Array<Int8>) {
    for (i in 0..params.getK()) {
        for (j in 0..params.getM()) {
            // nonce = (i << 8) + j
            let nonce: Int16 = ((i << 8) + j).toInt16()
            poly_uniform(A[i][j + 1], seed, nonce)
        }
    }
    }

    public func polymatklDouble(A: Array<Array<Array<Int64>>>) {
    for (i in 0..params.getK()) {
        for (j in 0..params.getL()) {
            let poly: Array<Int64> = A[i][j]
            for (k in 0..HAETAEParameters.N) {
                poly[k] *= 2
            }
        }
    }
    }

    public func polyveckDouble(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] *= 2
        }
    }
    }

    public func unpackPolyEta(r: Array<Int64>, a: Array<Int8>, offset: Int64) {
    for (i in 0..HAETAEParameters.N / 4) {
        let b: Int64 = a[offset + i] & 0xFF
        let t0: Int64 = (& 0x3 as b)
        let t1: Int64 = (b >> 2) & 0x3
        let t2: Int64 = (b >> 4) & 0x3
        let t3: Int64 = (b >> 6) & 0x3
        r[4 * i] = HAETAEParameters.ETA - t0
        r[4 * i + 1] = HAETAEParameters.ETA - t1
        r[4 * i + 2] = HAETAEParameters.ETA - t2
        r[4 * i + 3] = HAETAEParameters.ETA - t3
    }
    }

    public func unpackPoly2Eta(r: Array<Int64>, a: Array<Int8>, offset: Int64) {
    for (i in 0..HAETAEParameters.N / 8) {
        let idx: Int64 = offset + 3 * i
        let b0: Int64 = a[idx] & 0xFF
        let b1: Int64 = a[idx + 1] & 0xFF
        let b2: Int64 = a[idx + 2] & 0xFF
        let t0: Int64 = (& 0x7 as b0)
        let t1: Int64 = (b0 >> 3) & 0x7
        let t2: Int64 = ((b0 >> 6) | (b1 << 2)) & 0x7
        let t3: Int64 = (b1 >> 1) & 0x7
        let t4: Int64 = (b1 >> 4) & 0x7
        let t5: Int64 = ((b1 >> 7) | (b2 << 1)) & 0x7
        let t6: Int64 = (b2 >> 2) & 0x7
        let t7: Int64 = (b2 >> 5) & 0x7
        r[8 * i] = 2 * HAETAEParameters.ETA - t0
        r[8 * i + 1] = 2 * HAETAEParameters.ETA - t1
        r[8 * i + 2] = 2 * HAETAEParameters.ETA - t2
        r[8 * i + 3] = 2 * HAETAEParameters.ETA - t3
        r[8 * i + 4] = 2 * HAETAEParameters.ETA - t4
        r[8 * i + 5] = 2 * HAETAEParameters.ETA - t5
        r[8 * i + 6] = 2 * HAETAEParameters.ETA - t6
        r[8 * i + 7] = 2 * HAETAEParameters.ETA - t7
    }
    }

    public func unpackSk(A: Array<Array<Array<Int64>>>, s0: Array<Array<Int64>>, s1: Array<Array<Int64>>, key: Array<Int8>, sk: Array<Int8>) {
    // Unpack public key part (fills A)
    // Unpack s0 (M polynomials, eta‑packed)
    fills A)        unpackVk(A, sk);        int offset = params.getPublicKeyBytes();a‑packed)        int polyEtaPackedBytes = HAETAEParameters.POLYETA_PACKED_BYTES;        for (int i = 0; i < params.getM(); i++)        {
            unpackPolyEta(s0[i], sk, offset + i * polyEtaPackedBytes);
        }
    // Unpack s1 (K polynomials, 2*eta‑packed for modes 2/3, eta‑packed for mode 5)
    offset += params.getM() * polyEtaPackedBytes;r mode 5)        if (params == HAETAEParameters.haetae2 || params == HAETAEParameters.haetae3)        {
            int poly2EtaPackedBytes = params.getPoly2etaPackedBytes();
            for (int i = 0; i < params.getK(); i++)
            {
                unpackPoly2Eta(s1[i], sk, offset + i * poly2EtaPackedBytes);
            }
            offset += params.getK() * poly2EtaPackedBytes;
        }
    else        { // haetae5
            for (int i = 0; i < params.getK(); i++)
            {
                unpackPolyEta(s1[i], sk, offset + i * polyEtaPackedBytes);
            }
            offset += params.getK() * polyEtaPackedBytes;
        }
    // Copy the remaining 32‑byte key seed
    key seed        Array::copyOf(sk,  HAETAEParameters.SEED_BYTES)
    }

    public func part(A: fills): key {
    unpackPolyEta(s0[i], sk, offset + i * polyEtaPackedBytes)
    }

    static public func renormalize(x: Array<Int64>) {
    x[1] += (x[0] >>> 48)
    x[0] &= (1L << 48) - 1
    }

    static public func sq64(r: Array<Int64>, a: Int64) {
    let al: Int64 = a & 0xFFFFFFFFL
    // low 32 bits
    let ah: Int64 = a >>> 32
    // high 32 bits (unsigned shift)
    // Low 64 bits of the product (a * a)
    t (a * a)        r[0] = a * a
    // Compute high 64 bits: 2 * ah * al + (al*al >> 32), then shift right by 32 and add ah*ah
    add ah*ah        long alSqHigh = (al * al) >>> 32
    // (al*al) >> 32 (unsigned)
    let cross: Int64 = ah * al * 2
    // 2 * ah * al (may overflow, but we handle as signed)
    let high: Int64 = cross + alSqHigh
    high = high >>> 32
    // (cross + alSqHigh) >> 32 (unsigned)
    high += ah * ah
    r[1] = high
    }

    static public func mul64(r: Array<Int64>, b: Int64, a: Int64) {
    let al: Int64 = a & 0xFFFFFFFFL
    // low 32 bits of a
    let ah: Int64 = a >>> 32
    // high 32 bits of a
    let bl: Int64 = b & 0xFFFFFFFFL
    // low 32 bits of b
    let bh: Int64 = b >>> 32
    // high 32 bits of b
    // Low 64 bits of the product
    e product        r[0] = a * b
    // Compute high part: (ah*bl + al*bh + (al*bl)>>32) >> 32  +  ah*bh
    +  ah*bh        long albl = al * bl
    let albl_high: Int64 = albl >>> 32
    // (al * bl) >> 32
    let cross: Int64 = ah * bl + al * bh + albl_high
    // sum may overflow, but that's fine
        r[1] = (cross >>> 32) + (ah * bh);
    }

    static public func mul48(r: Array<Int64>, b: Int64, a: Int64) {
    mul64(r, b, a)
    r[1] <<= 16
    r[1] ^= r[0] >>> 48
    r[0] &= 0xFFFFFFFFFFFFL
    }

    static public func smulh48(a: Int64, b: Int64): Int64 {
    // Use 128-bit multiplication emulation
    mulation        long a_high = a >> 24
    let a_low: Int64 = a - (a_high << 24)
    let b_high: Int64 = b >> 24
    let b_low: Int64 = b - (b_high << 24)
    let res: Int64 = (a_low * b_low) >> 24
    res += a_low * b_high + a_high * b_low + (1L << 23)
    // rounding
    res >>= 24
    return res + a_high * b_high
    }

    static public func approxExp(x: Int64): Int64 {
    let result: Int64 = 0xFFFFFFFFFFF5A74AL
    // -0x0000B6C6340925AELL as signed
    result = ((smulh48(result, x) + (1L << 2)) >> 3) + 0x0000B4BD4DF85227L
    result = ((smulh48(result, x) + (1L << 2)) >> 3) - 0x0000887F727491E2L
    result = ((smulh48(result, x) + (1L << 1)) >> 2) + 0x0000AAAA643C7E8DL
    result = ((smulh48(result, x) + (1L << 1)) >> 2) - 0x0000AAAAA98179E6L
    result = ((smulh48(result, x) + 1L) >> 1) + 0x0000FFFFFFFB2E7AL
    result = ((smulh48(result, x) + 1L) >> 1) - 0x0000FFFFFFFFF85FL
    result = ((smulh48(result, x))) + 0x0000FFFFFFFFFFFCL
    return result
    }

    static public func sampleGauss16(rand16: Int64): Int64 {
    let r: Int64 = 0
    for (i in 0..CDTLEN) {
        r += ((CDT[i] - rand16) >> 63) & 1L
    }
    return r
    }

    static public func sampleGaussSigma76(r: Array<Int64>, sqr: Array<Int64>, rand: Array<Int8>, pos: Int64): Int64 {
    // Extract random bits
    dom bits        long rand_gauss16 = (rand[pos + 0] & 0xFFL) | ((rand[pos + 1] & 0xFFL) << 8)
    let rand_rej: Int64 = (rand[pos + 2] & 0xFFL) | ((rand[pos + 3] & 0xFFL) << 8) |            ((rand[pos + 4] & 0xFFL) << 16) | ((rand[pos + 5] & 0xFFL) << 24) |            ((rand[pos + 6] & 0xFFL) << 32) | ((rand[pos + 7] & 0xFFL) << 40)
    let x: Int64 = sampleGauss16(rand_gauss16)
    let y: Array<Int64> = Array<Int64>(2)
    y[0] = (rand[pos + 8] & 0xFFL) | ((rand[pos + 9] & 0xFFL) << 8) |            ((rand[pos + 10] & 0xFFL) << 16) | ((rand[pos + 11] & 0xFFL) << 24) |            ((rand[pos + 12] & 0xFFL) << 32) | ((rand[pos + 13] & 0xFFL) << 40)
    y[1] = (rand[pos + 14] & 0xFFL) | ((rand[pos + 15] & 0xFFL) << 8) |            ((rand[pos + 16] & 0xFFL) << 16) | (x << 24)
    // r := round y
    = round y        long sample = (y[0] >>> 15) ^ (y[1] << 33)
    sample += 1
    sample >>>= 1
    r[0] = sample
    fixpointSquare(sqr, y)
    let exp_in: Int64 = sqr[1] - ((x * x) << (68 - 48))
    exp_in <<= 20
    exp_in |= sqr[0] >>> 28
    exp_in += 1
    exp_in >>>= 1
    // Rejection logic
    ion logic        long rand_rej_even = rand_rej ^ (rand_rej & 1L)
    // clear lowest bit
    let exp_val: Int64 = approxExp(exp_in)
    let reject: Int64 = ((rand_rej_even - exp_val) >> 63) & 1L
    let clear: Int64 = ((sample | -sample) >> 63) | rand_rej
    return ((reject & clear) & 1L)
    }

    static public func sampleGauss(r: Array<Int64>, rOff: Int64, sqsum: Array<Int64>, buf: Array<Int8>, bufOffset: Int64, bufLen: Int64, len: Int64, dontWriteLast: Int64): Int64 {
    let pos: Int64 = bufOffset
    let bytecnt: Int64 = bufLen
    let coefcnt: Int64 = 0
    while (coefcnt < len)        {
            if (bytecnt < GAUSS_RAND_BYTES)
            {
                renormalize(sqsum);
                return coefcnt;
            }

            long[] sampleHolder = new long[1];
            long[] sqr = new long[2];
            long accepted;

            // For the last coefficient when dontWriteLast is set, use a dummy holder
            if (dontWriteLast != 0 && coefcnt == len - 1)
            {
                accepted = sampleGaussSigma76(sampleHolder, sqr, buf, pos);
            }
            else
            {
                accepted = sampleGaussSigma76(sampleHolder, sqr, buf, pos);
                r[rOff + (int) {
        coefcnt] = sampleHolder[0]
        }

            coefcnt += accepted;
            pos += GAUSS_RAND_BYTES;
            bytecnt -= GAUSS_RAND_BYTES;

            sqsum[0] += sqr[0] & -accepted;
            sqsum[1] += sqr[1] & -accepted
    }
    renormalize(sqsum)
    return len
    }

    static public func sampleGaussN(r: Array<Int64>, rOff: Int64, signs: Array<Int8>, signsOff: Int64, sqsum: Array<Int64>, seed: Array<Int8>, nonce: Int16, len: Int64) {
    // Initialize SHAKE‑256 stream
    6 stream        SHAKEDigest shake = new SHAKEDigest(256)
    shake.update(seed, 0, HAETAEParameters.CRH_BYTES)
    shake.update((byte)(nonce & 0xFF))
    shake.update((byte)((nonce >> 8) & 0xFF))
    let buf: Array<Int8> = Array<Int8>(POLY_HYPERBALL_NBLOCKS * SHAKE256_RATE)
    shake.doOutput(buf, 0, buf.size)
    // Copy sign bytes (first len/8 bytes)
    /8 bytes)        int signBytesLen = len / 8;        Array::copyOf(buf,  signBytesLen);        int bytecnt = buf.size - signBytesLen;        long coefcnt = sampleGauss(r, rOff, sqsum, buf, signBytesLen, bytecnt, len, len % HAETAEParameters.N);        int firstflag = 1;        while (coefcnt < len)        {
            int off = bytecnt % GAUSS_RAND_BYTES;
            // Move leftover bytes to beginning
            for (int i = 0; i < off; i++)
            {
                buf[i] = buf[bytecnt + signBytesLen * firstflag - off + i];
            }
            // Squeeze one more block
            shake.doOutput(buf, off, SHAKE256_RATE);
            bytecnt = SHAKE256_RATE + off;

            long added = sampleGauss(r, rOff + (int)coefcnt, sqsum, buf, 0, bytecnt, (int)(len - coefcnt), len % HAETAEParameters.N);
            coefcnt += added;
            firstflag = 0;
        }
    }

    static public func fixpointSquare(sqx: Array<Int64>, x: Array<Int64>) {
    let tmp: Array<Int64> = Array<Int64>(2)
    sq48(sqx, x[0])
    // shift right by 48, rounding (implicit)
    // shift right by 28, rounding
    implicit)        sqx[0] >>>= 48;        sqx[0] += sqx[1];        mul48(tmp, x[0], x[1]);        sqx[0] += tmp[0] << 1;        sqx[1] = tmp[1] << 1; rounding        sqx[0] >>>= 28;        sqx[0] += (sqx[1] << 20) & MASK48;        sqx[1] >>>= 28;        sq64(tmp, x[1]);        sqx[0] += (tmp[0] << 20) & MASK48;        sqx[1] += (tmp[0] >>> 28) + (tmp[1] << 36);        renormalize(sqx)
    }

    static public func fixpointMul(xy: Array<Int64>, x: Array<Int64>, y: Array<Int64>) {
    let tmp: Array<Int64> = Array<Int64>(2)
    mul48(xy, x[0], y[0])
    // shift right by 48, rounding
    rounding        xy[0] = xy[1] + (((xy[0] >>> 47) + 1) >>> 1)
    mul48(tmp, x[0], y[1])
    xy[0] += tmp[0]
    xy[1] = tmp[1]
    mulacc48(xy, x[1], y[0])
    // shift right by 28, rounding
    rounding        xy[0] += 1L << 27
    xy[0] >>>= 28
    xy[0] += (xy[1] << 20) & MASK48
    xy[1] >>>= 28
    mul64(tmp, x[1], y[1])
    xy[0] += (tmp[0] << 20) & MASK48
    xy[1] += (tmp[0] >>> 28) + (tmp[1] << 36)
    renormalize(xy)
    }

    static public func fixpointAdd(xy: Array<Int64>, x: Array<Int64>, y: Array<Int64>) {
    xy[0] = x[0] + y[0]
    xy[1] = x[1] + y[1]
    }

    static public func fixpointSub(xminy: Array<Int64>, x: Array<Int64>, y: Array<Int64>) {
    let yneg: Array<Int64> = Array<Int64>(2)
    copyCneg(yneg, y, 1)
    fixpointAdd(xminy, x, yneg)
    }

    static public func copyCneg(y: Array<Int64>, x: Array<Int64>, sign: Int64) {
    let mask: Int64 = -(long)sign
    y[0] = (mask & MASK48) ^ x[0]
    y[1] = mask ^ x[1]
    y[0] += sign
    renormalize(y)
    }

    static public func cneg(x: Array<Int64>, sign: Int64) {
    let mask: Int64 = -(long)sign
    x[0] ^= mask & MASK48
    x[1] ^= mask
    x[0] += sign
    renormalize(x)
    }

    static public func fixpointSubFromThreeHalves(x: Array<Int64>) {
    cneg(x, 1)
    x[1] += 3L << 27
    // 3/2 in fp96_76 (left shift by 28 would be "3")
    renormalize(x)
    }

    static public func fixpointUnsignedSignedMul(xy: Array<Int64>, y: Array<Int64>) {
    let x: Array<Int64> = Array<Int64>(2)
    let z: Array<Int64> = Array<Int64>(2)
    let sign: Int64 = (y[1] >> 63) & 1.toInt64()
    copyCneg(x, y, sign)
    fixpointMul(z, x, xy)
    copyCneg(xy, z, sign)
    }

    public func fixpointNewtonInvSqrt(invsqrtx: Array<Int64>, xhalf: Array<Int64>) {
    let tmp: Array<Int64> = Array<Int64>(2)
    let tmp2: Array<Int64> = Array<Int64>(2)
    // First iteration: start_times_threehalves - start_cube * xhalf
    e * xhalf        fixpointMul(tmp, xhalf, params.getStartCube())
    fixpointSub(invsqrtx, params.getStartTimesThreehalves(), tmp)
    for (i in 0..6) {
        fixpointSquare(tmp, invsqrtx)
        // tmp = y^2
        fixpointMul(tmp2, xhalf, tmp)
        // tmp2 = x/2 * y^2
        fixpointSubFromThreeHalves(tmp2)
        // tmp2 = 3/2 - x/2 * y^2
        fixpointUnsignedSignedMul(invsqrtx, tmp2)
        // y = y * (3/2 - x/2 * y^2)
    }
    }

    public func fixRound(num: Int64): Int64 {
    return (num + params.getLnHalf()) >> params.getLnBits()
    }

    public func polyfixRound(a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = fixRound(b[i])
    }
    }

    public func polyfixveclRound(a: Array<Array<Int64>>, b: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyfixRound(a[i], b[i])
    }
    }

    public func polyfixveckRound(a: Array<Array<Int64>>, b: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyfixRound(a[i], b[i])
    }
    }

    public func polyveclNtt(x: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyNtt(x[i])
    }
    }

    public func polyveclPointwiseAccMontgomery(w: Array<Int64>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    polyPointwiseMontgomery(w, u[0], v[0])
    for (j in 0..params.getL()) {
        polyAccPointwiseMontgomery(w, u[j], v[j])
    }
    }

    public func polymatklPointwiseMontgomery(t: Array<Array<Int64>>, mat: Array<Array<Array<Int64>>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyveclPointwiseAccMontgomery(t[i], mat[i], v)
    }
    }

    public func freeze2q(a: Int64): Int64 {
    let t: Int64 = ((long)a * DQREC) >> 32
    let r: Int64 = a - t * HAETAEParameters.DQ
    // -4Q < r < 4Q
    r += (r >> 31) & (HAETAEParameters.DQ * 2)
    // 0 <= r < 4Q
    r -= ~((r - HAETAEParameters.DQ) >> 31) & HAETAEParameters.DQ
    // 0 <= r < 2Q
    return r.toInt64()
    }

    public func polyFreeze2q(a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = freeze2q(a[i])
    }
    }

    public func polyveckFreeze2q(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyFreeze2q(v[i])
    }
    }

    public func polyFromcrt(w: Array<Int64>, u: Array<Int64>, v: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        let xq: Int64 = u[i]
        let x2: Int64 = v[i]
        w[i] = xq + (HAETAEParameters.Q & -(((xq ^ x2) & 1)))
    }
    }

    public func polyFromcrt0(w: Array<Int64>, u: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        let xq: Int64 = u[i]
        w[i] = xq + (HAETAEParameters.Q & -(xq & 1))
    }
    }

    public func polyveckPolyFromcrt(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Int64>) {
    polyFromcrt(w[0], u[0], v)
    for (i in 0..params.getK()) {
        polyFromcrt0(w[i], u[i])
    }
    }

    public func decomposeHint(r: Int64): Int64 {
    let hb: Int64 = (r + params.getHalfAlphaHint()) >> params.getLogAlphaHint()
    let maxHint: Int64 = (HAETAEParameters.DQ - 2) / params.getAlphaHint()
    let edgecase: Int64 = (maxHint - (hb + 1)) >> 31
    hb -= maxHint & edgecase
    return hb
    }

    public func polyveckHighbitsHint(w: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        let wi: Array<Int64> = w[i]
        let vi: Array<Int64> = v[i]
        for (j in 0..HAETAEParameters.N) {
            wi[j] = decomposeHint(vi[j])
        }
    }
    }

    public func polyLsb(a0: Array<Int64>, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a0[i] = a[i] & 1
    }
    }

    public func packVecHighbits(buf: Array<Int8>, offset: Int64, v: Array<Array<Int64>>) {
    let packedBytesPerPoly: Int64 = HAETAEParameters.POLY_HIGHBITS_PACKED_BYTES
    for (i in 0..params.getK()) {
        packPolyHighbits(buf, offset + i * packedBytesPerPoly, v[i])
    }
    }

    public func packPolyHighbits(buf: Array<Int8>, offset: Int64, a: Array<Int64>) {
    if (params != HAETAEParameters.haetae5)        {
            // Mode 5: 8 bits per coefficient -> simple
            for (int i = 0; i < HAETAEParameters.N; i++)
            {
                buf[offset + i] = (byte)(a[i] & 0xFF) {
        ;
            }
    }
    else        {
            // Modes 2 & 3: 9 bits per coefficient, 8 coefficients -> 9 bytes
            for (int i = 0; i < HAETAEParameters.N / 8; i++)
            {
                int base = i * 8;
                int b0 = a[base];
                int b1 = a[base + 1];
                int b2 = a[base + 2];
                int b3 = a[base + 3];
                int b4 = a[base + 4];
                int b5 = a[base + 5];
                int b6 = a[base + 6];
                int b7 = a[base + 7];

                int outOffset = offset + 9 * i;
                buf[outOffset] = (byte)(b0 & 0xFF);
                buf[outOffset + 1] = (byte)(((b0 >> 8) & 0x01) | ((b1 & 0x7F) << 1));
                buf[outOffset + 2] = (byte)(((b1 >> 7) & 0x03) | ((b2 & 0x3F) << 2));
                buf[outOffset + 3] = (byte)(((b2 >> 6) & 0x07) | ((b3 & 0x1F) << 3));
                buf[outOffset + 4] = (byte)(((b3 >> 5) & 0x0F) | ((b4 & 0x0F) << 4));
                buf[outOffset + 5] = (byte)(((b4 >> 4) & 0x1F) | ((b5 & 0x07) << 5));
                buf[outOffset + 6] = (byte)(((b5 >> 3) & 0x3F) | ((b6 & 0x03) << 6));
                buf[outOffset + 7] = (byte)(((b6 >> 2) & 0x7F) | ((b7 & 0x01) << 7));
                buf[outOffset + 8] = (byte)((b7 >> 1) & 0xFF);
            }
        }
    }

    public func packPolyLsb(buf: Array<Int8>, offset: Int64, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        if ((i % 8) == 0) {
            buf[offset + i / 8] = 0
        }
        buf[offset + i / 8] |= (a[i] & 1) << (i % 8)
    }
    }

    public func polyChallenge(c: Array<Int64>, highbitsLsb: Array<Int8>, mu: Array<Int8>) {
    if (params == HAETAEParameters.haetae2 || params == HAETAEParameters.haetae3)        {
            // Modes 2 & 3: generate a sparse polynomial with exactly TAU ones
            SHAKEDigest shake = new SHAKEDigest(256);
            shake.update(highbitsLsb, 0, highbitsLsb.size);
            shake.update(mu, 0, HAETAEParameters.SEED_BYTES);

            byte[] buf = new byte[SHAKE256_RATE];
            shake.doOutput(buf, 0, SHAKE256_RATE);
            int pos = 0;

            // Initialize c to zeros
            for (int i = 0; i < HAETAEParameters.N; i++)
            {
                c[i] = 0;
            }

            for (int i = HAETAEParameters.N - params.getTau(); i < HAETAEParameters.N; i++)
            {
                int b;
                do
                {
                    if (pos >= SHAKE256_RATE)
                    {
                        shake.doOutput(buf, 0, SHAKE256_RATE);
                        pos = 0;
                    }
                    b = buf[pos++] & 0xFF;
                }
                while (b > i) {
        ;
                c[i] = c[b];
                c[b] = 1;
            }
    }
    else        { // haetae5
            // Mode 5: generate a 256-bit string with exactly TAU ones (TAU = 128)
            SHAKEDigest shake = new SHAKEDigest(256);
            shake.update(highbitsLsb, 0, highbitsLsb.size);
            shake.update(mu, 0, HAETAEParameters.SEED_BYTES);

            byte[] buf = new byte[32];
            shake.doFinal(buf, 0, 32);

            int hwt = 0;
            for (int i = 0; i < 32; i++)
            {
                hwt += hammingWeight8(buf[i]);
            }

            int cond = 128 - hwt;
            int mask = 0xFF & (cond >> 8); // 0xFF if cond < 0, else 0
            int w0 = -(buf[0] & 1);        // -1 if LSB set, else 0
            // Branchless select: mask = (cond != 0) ? mask : w0
            // condNonZero is -1 if cond != 0 (any bit set), else 0.
            int condNonZero = -((cond | -cond) >>> 31);
            mask = w0 ^ (condNonZero & (mask ^ w0));

            for (int i = 0; i < 32; i++)
            {
                int b = (buf[i] ^ mask) & 0xFF;
                buf[i] = (byte)b;
                c[8 * i] = (b) & 1;
                c[8 * i + 1] = (b >> 1) & 1;
                c[8 * i + 2] = (b >> 2) & 1;
                c[8 * i + 3] = (b >> 3) & 1;
                c[8 * i + 4] = (b >> 4) & 1;
                c[8 * i + 5] = (b >> 5) & 1;
                c[8 * i + 6] = (b >> 6) & 1;
                c[8 * i + 7] = (b >> 7) & 1;
            }
        }
    }

    static public func hammingWeight8(x: Int64): Int64 {
    x = (x & 0x55) + ((x >> 1) & 0x55)
    x = (x & 0x33) + ((x >> 2) & 0x33)
    x = (x & 0x0F) + ((x >> 4) & 0x0F)
    return x
    }

    public func polyveckPolyPointwiseMontgomery(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Int64>) {
    for (i in 0..params.getK()) {
        polyPointwiseMontgomery(w[i], u[i], v)
    }
    }

    public func polyveclCneg(v: Array<Array<Int64>>, b: Int64) {
    let factor: Int64 = 1 - 2 * b
    // 1 if b==0, -1 if b==1
    for (i in 0..params.getL()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] *= factor
        }
    }
    }

    public func polyveckCneg(v: Array<Array<Int64>>, b: Int64) {
    let factor: Int64 = 1 - 2 * b
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] *= factor
        }
    }
    }

    public func polyfixAdd(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        c[i] = a[i] + params.getLn() * b[i]
    }
    }

    public func polyfixveclAdd(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyfixAdd(w[i], u[i], v[i])
    }
    }

    public func polyfixveckAdd(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyfixAdd(w[i], u[i], v[i])
    }
    }

    public func polyfixveclkSqnorm2(a: Array<Array<Int64>>, b: Array<Array<Int64>>): Int64 {
    let ret: Int64 = 0
    for (i in 0..params.getL()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = a[i][j]
            ret += coeff * coeff
        }
    }
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = b[i][j]
            ret += coeff * coeff
        }
    }
    return ret
    }

    public func polyfixveclDouble(b: Array<Array<Int64>>, a: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        for (j in 0..HAETAEParameters.N) {
            b[i][j] = 2 * a[i][j]
        }
    }
    }

    public func polyfixveckDouble(b: Array<Array<Int64>>, a: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            b[i][j] = 2 * a[i][j]
        }
    }
    }

    public func polyfixfixSub(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        c[i] = a[i] - b[i]
    }
    }

    public func polyfixfixveclSub(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyfixfixSub(w[i], u[i], v[i])
    }
    }

    public func polyfixfixveckSub(w: Array<Array<Int64>>, u: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyfixfixSub(w[i], u[i], v[i])
    }
    }

    public func polyveckCaddDQ2ALPHA(h: Array<Array<Int64>>) {
    let maxHint: Int64 = (HAETAEParameters.DQ - 2) / params.getAlphaHint()
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = h[i][j]
            // (coeff >> 31) is -1 if negative, 0 otherwise
            ive, 0 otherwise                h[i][j] = coeff + ((coeff >> 31) & maxHint)
        }
    }
    }

    public func polyLowbits(a1: Array<Int64>, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        let lb: Int64 = a[i] & 0xFF
        let center: Int64 = (128 - (lb + 1)) >> 31
        a1[i] = lb - (256 & center)
    }
    }

    public func polyveclLowbits(v1: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyLowbits(v1[i], v[i])
    }
    }

    public func polyHighbits(a2: Array<Int64>, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a2[i] = (a[i] + 128) >> 8
    }
    }

    public func polyveclHighbits(v2: Array<Array<Int64>>, v: Array<Array<Int64>>) {
    for (i in 0..params.getL()) {
        polyHighbits(v2[i], v[i])
    }
    }

    public func packSig(sig: Array<Int8>, c: Array<Int64>, lowbitsZ1: Array<Array<Int64>>, highbitsZ1: Array<Array<Int64>>, h: Array<Array<Int64>>): Int64 {
    let offset: Int64 = 0
    // 1. Pack challenge c (N bits -> N/8 bytes). Branchless: c[i] in {-1, 0, +1},
    1, 0, +1},
        // so ((c[i] | -c[i]) >>> 31) is 1 iff c[i] != 0, else 0.
        for (int i = 0; i < HAETAEParameters.N; i++)
        {            int ci = c[i]
    let nonzero: Int64 = (ci | -ci) >>> 31
    sig[offset + i / 8] |= (byte)(nonzero << (i % 8))
    }
        offset += HAETAEParameters.N / 8;

        // 2. Pack lowbits of z1 (L * N bytes) – each coefficient is exactly one byte (since lowbits in [-128,127] fits in signed byte)
        for (int i = 0; i < params.getL(); i++)
        {            polyDecomposedPack(sig, offset + HAETAEParameters.N * i, lowbitsZ1[i])
    }
        offset += params.getL() * HAETAEParameters.N;

        // 3. Encode highbits_z1 and h using custom compression
        byte[] encodedHbZ1 = new byte[HAETAEParameters.N * params.getL()]; // max possible size
        byte[] encodedH = new byte[HAETAEParameters.N * params.getK()];

        int sizeEncHbZ1 = encodeHbZ1(encodedHbZ1, highbitsZ1);
        int sizeEncH = encodeH(encodedH, h);

        if (sizeEncH == 0 || sizeEncHbZ1 == 0)
        {            return 1
    // encoding failed
    }

        // Check that size offsets are within one byte
        if (sizeEncH < params.getBaseEncH() ||
            sizeEncHbZ1 < params.getBaseEncHbZ1() ||
            sizeEncH > params.getBaseEncH() + 255 ||
            sizeEncHbZ1 > params.getBaseEncHbZ1() + 255)
        {            return 1
    }

        int offsetEncHbZ1 = sizeEncHbZ1 - params.getBaseEncHbZ1();
        int offsetEncH = sizeEncH - params.getBaseEncH();

        // Check total size
        if (HAETAEParameters.SEED_BYTES + params.getL() * HAETAEParameters.N + 2 + sizeEncHbZ1 + sizeEncH >
            params.getCryptoBytes())
        {            return 1
    }

        sig[offset] = (byte)offsetEncHbZ1;
        sig[offset + 1] = (byte)offsetEncH;
        offset += 2;

        Array::copyOf(encodedHbZ1,  sizeEncHbZ1);
        offset += sizeEncHbZ1;

        Array::copyOf(encodedH,  sizeEncH);

        return 0
    }

    public func polyDecomposedPack(out: Array<Int8>, outOff: Int64, a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        out[outOff + i] = (byte)a[i]
    }
    }

    static public func ransEncInit(): Int64 {
    return RANS_BYTE_L
    }

    static public func ransEncPutSymbol(r: Array<Int64>, ptr: Array<Int8>, ptrOff: Int64, sym: RansEncSymbol): Int64 {
    let x: Int64 = r[0]
    let x_max: Int64 = sym.x_max
    if (x >= x_max)        {
            do
            {
                ptr[--ptrOff] = (byte)(x & 0xFF);
                x >>>= 8;
            }
            while (x >= x_max) {
    }
    // x = C(s,x)
    = C(s,x)        long product = ((x & 0xFFFFFFFFL) * (sym.rcp_freq & 0xFFFFFFFFL)) >>> 32
    let q: Int64 = (product >>> sym.rcp_shift).toInt64()
    r[0] = x + sym.bias + q * sym.cmpl_freq
    return ptrOff
    }

    static public func ransEncFlush(state: Array<Int64>, ptr: Array<Int8>, ptrOff: Int64): Int64 {
    let x: Int64 = state[0]
    ptrOff -= 4
    ptr[ptrOff] = (byte)(x)
    ptr[ptrOff + 1] = (byte)(x >>> 8)
    ptr[ptrOff + 2] = (byte)(x >>> 16)
    ptr[ptrOff + 3] = (byte)(x >>> 24)
    return ptrOff
    }

    public func encodeH(buf: Array<Int8>, h: Array<Array<Int64>>): Int64 {
    let sizeH: Int64 = HAETAEParameters.N * params.getK()
    let encoding: Array<Int8> = Array<Int8>(sizeH)
    // upper bound
    let state: Array<Int64> = Array<Int64>(1)
    let ptr: Int64 = encoding.size
    state[0] = ransEncInit()
    var i = sizeH
    while (i > 0) {
        let idx: Int64 = i - 1
        let polyIdx: Int64 = idx / HAETAEParameters.N
        let coeffIdx: Int64 = idx % HAETAEParameters.N
        let tmp: Int64 = h[polyIdx][coeffIdx]
        // Check for out‑of‑range values
        ‑range values            if (H_CUT < tmp && tmp <= H_CUT + params.getOffset_h())            {
                return 0;
            }
        // Map to dense symbol index (branchless: subtract offset iff tmp > H_CUT+offset_h)
        // diff = (H_CUT + offset_h) - tmp;  sign bit set (-1) iff tmp > H_CUT+offset_h.
        UT+offset_h)UT+offset_h.            int diff = (H_CUT + params.getOffset_h()) - tmp;            int over = diff >> 31;            tmp -= over & params.getOffset_h();            int s = tmp; // s is in 0..255 for valid inputs            ptr = ransEncPutSymbol(state, encoding, ptr, params.getEsyms_h()[s]);            if (ptr < 4)            {
                return 0; // safety
            }
        i--
    }
    ptr = ransEncFlush(state, encoding, ptr)
    let sizeEncoded: Int64 = encoding.size - ptr
    Array::copyOf(encoding,  sizeEncoded)
    return sizeEncoded
    }

    public func encodeHbZ1(buf: Array<Int8>, hbZ1: Array<Array<Int64>>): Int64 {
    let sizeHbZ1: Int64 = HAETAEParameters.N * params.getL()
    let encoding: Array<Int8> = Array<Int8>(sizeHbZ1)
    let state: Array<Int64> = Array<Int64>(1)
    let ptr: Int64 = encoding.size
    state[0] = ransEncInit()
    var i = sizeHbZ1
    while (i > 0) {
        let idx: Int64 = i - 1
        let polyIdx: Int64 = idx / HAETAEParameters.N
        let coeffIdx: Int64 = idx % HAETAEParameters.N
        let tmp: Int64 = hbZ1[polyIdx][coeffIdx] + params.getOffset_hb_z1()
        if (tmp < 0 || params.getM_hb_z1() <= tmp) {
            return 0
        }
        let s: Int64 = tmp
        ptr = ransEncPutSymbol(state, encoding, ptr, params.getEsyms_hb_z1()[s])
        if (ptr < 4) {
            return 0
        }
        i--
    }
    ptr = ransEncFlush(state, encoding, ptr)
    let sizeEncoded: Int64 = encoding.size - ptr
    Array::copyOf(encoding,  sizeEncoded)
    return sizeEncoded
    }

    public func fixpointMulHigh(xy: Array<Int64>, x: Array<Int64>, y: Int64) {
    let tmp: Array<Int64> = Array<Int64>(2)
    mul48(xy, x[0], y)
    mul48(tmp, x[1], y)
    xy[1] += tmp[0]
    // Shift right by 28 with rounding
    rounding        xy[0] += 1L << 27
    xy[0] >>>= 28
    xy[0] += (xy[1] << 20) & MASK48
    xy[1] >>>= 28
    xy[1] += tmp[1] << 20
    renormalize(xy)
    }

    static public func fixpointMulRnd13(x: Int64, y: Array<Int64>, sign: Int64): Int64 {
    // Convert x to fp96_76 format: effectively x * 2^16
    x * 2^16        long[] xx = new long[2]
    xx[1] = x >>> 32
    // high 32 bits
    xx[0] = (x & 0xFFFFFFFFL) << 16
    // low 32 bits shifted left by 16
    let tmp: Array<Int64> = Array<Int64>(2)
    fixpointMul(tmp, xx, y)
    // Round: (tmp.high + 2^14) >> 15
    // Apply sign: (1 - 2*sign) * res
    14) >> 15        long res = (tmp[1] + (1L << 14)) >> 15;gn) * res        return (int)((1L - 2L * sign) * res)
    }

    public func polyfixveclkSampleHyperball(y1: Array<Array<Int64>>, y2: Array<Array<Int64>>, b: Array<Int8>, seed: Array<Int8>, nonce: Int16): Int16 {
    let ni: Int16 = nonce
    let totalPolys: Int64 = params.getL() + params.getK()
    let samples: Array<Int64> = Array<Int64>(HAETAEParameters.N * totalPolys)
    let signs: Array<Int8> = Array<Int8>((HAETAEParameters.N * totalPolys) / 8)
    let sqsum: Array<Int64> = Array<Int64>(2)
    let invsqrt: Array<Int64> = Array<Int64>(2)
    let b0SqLn2: Int64 = ((long)(params.getB0() * params.getB0())) *            params.getLn() * params.getLn()
    while (true) {
        // Reset squared sum
        sqsum[0] = 0
        sqsum[1] = 0
        // Sample first two polynomials with N+1 coefficients
        coefficients            sampleGaussN(samples, 0, signs, 0, sqsum, seed, ni++, HAETAEParameters.N + 1)
        sampleGaussN(samples, HAETAEParameters.N, signs, HAETAEParameters.N / 8,                sqsum, seed, ni++, HAETAEParameters.N + 1)
        // Sample the remaining polynomials (with N coefficients)
        coefficients)            for (int i = 2
        i < totalPolys
        i++)            {
                sampleGaussN(samples, HAETAEParameters.N * i,
                    signs, (HAETAEParameters.N / 8) * i,
                    sqsum, seed, ni++, HAETAEParameters.N);
            }
        // Divide sqsum by 2 (with rounding)
        // invsqrt = 1 / sqrt(sqsum)
        // sqsum = invsqrt * scale   (scale = (B0 * LN + SQNM/2) << (28-13))
        // Fill y1 (L polynomials)
        ith rounding)            sqsum[0] += 1;            sqsum[0] >>>= 1;            sqsum[0] += (sqsum[1] & 1L) << 47;            sqsum[1] >>>= 1;            sqsum[1] += sqsum[0] >>> 48;            sqsum[0] &= MASK48;/ sqrt(sqsum)            fixpointNewtonInvSqrt(invsqrt, sqsum);) << (28-13))            long scaleRaw = (long)(params.getB0() * params.getLn() + params.getSqnm() / 2.0);            long scale = scaleRaw << (28 - params.getLnBits());            fixpointMulHigh(sqsum, invsqrt, scale); polynomials)            for (int i = 0; i < params.getL(); i++)            {
                for (int j = 0; j < HAETAEParameters.N; j++)
                {
                    int idx = i * HAETAEParameters.N + j;
                    long sample = samples[idx];
                    int signBit = (signs[idx / 8] >> (idx % 8)) & 1;
                    y1[i][j] = fixpointMulRnd13(sample, sqsum, signBit);
                }
            }
        // Fill y2 (K polynomials)
        polynomials)            for (int i = 0; i < params.getK(); i++)            {
                for (int j = 0; j < HAETAEParameters.N; j++)
                {
                    int idx = (params.getL() + i) * HAETAEParameters.N + j;
                    long sample = samples[idx];
                    int signBit = (signs[idx / 8] >> (idx % 8)) & 1;
                    y2[i][j] = fixpointMulRnd13(sample, sqsum, signBit);
                }
            }
        if (!(polyfixveclkSqnorm2(y1, y2) > b0SqLn2)) {
            break
        }
    }
    // Generate the extra byte b using SHAKE‑256
    SHAKE‑256        SHAKEDigest shake = new SHAKEDigest(256)
    shake.update(seed, 0, HAETAEParameters.CRH_BYTES)
    shake.update((byte)(ni & 0xFF))
    shake.update((byte)((ni >> 8) & 0xFF))
    let out: Array<Int8> = Array<Int8>(1)
    shake.doFinal(out, 0, 1)
    b[0] = out[0]
    return ni
    }

    public func cryptoSignSignatureInternal(sig: Array<Int8>, m: Array<Int8>, pre: Array<Int8>, rnd: Array<Int8>, sk: Array<Int8>): Int64 {
    // Buffers
    Buffers        byte[] buf = new byte[params.getPolyveckHighbitsPackedBytes() + HAETAEParameters.POLYC_PACKED_BYTES]
    let seedbuf: Array<Int8> = Array<Int8>(HAETAEParameters.CRH_BYTES)
    let key: Array<Int8> = Array<Int8>(HAETAEParameters.SEED_BYTES)
    let mu: Array<Int8> = Array<Int8>(HAETAEParameters.CRH_BYTES)
    let b: Array<Int8> = Array<Int8>(1)
    let counter: Int16 = 0
    // Secret vectors
    t vectors        int[][][] A1 = new int[params.getK()][params.getL()][HAETAEParameters.N]
    int[][] s1 = new int[params.getM()][HAETAEParameters.N]
    int[][] s2 = new int[params.getK()][HAETAEParameters.N]
    // Unpack secret key
    ecret key        unpackSk(A1, s1, s2, key, sk)
    // Compute mu = H(pk, pre, m)
    , pre, m)        SHAKEDigest shake = new SHAKEDigest(256);        shake.update(sk, 0, params.getPublicKeyBytes());        if (pre != null)        {
            shake.update(pre, 0, pre.size);
        }
    // seedbuf = H(key, rnd, mu)
    // NTT of secret vectors
    // Temporary arrays for the rejection loop
    shake.update(m, 0, m.size);        shake.doFinal(mu, 0, HAETAEParameters.CRH_BYTES); rnd, mu)        shake.reset();        shake.update(key, 0, HAETAEParameters.SEED_BYTES);        shake.update(rnd, 0, HAETAEParameters.SEED_BYTES);        shake.update(mu, 0, HAETAEParameters.CRH_BYTES);        shake.doFinal(seedbuf, 0, HAETAEParameters.CRH_BYTES);t vectors        polyvecmNtt(s1);        polyveckNtt(s2);tion loop        int[][] y1 = new int[params.getL()][HAETAEParameters.N];        int[][] y2 = new int[params.getK()][HAETAEParameters.N];        int[][] z1 = new int[params.getL()][HAETAEParameters.N];        int[][] z2 = new int[params.getK()][HAETAEParameters.N];        int[][] z1rnd = new int[params.getL()][HAETAEParameters.N];        int[][] z2rnd = new int[params.getK()][HAETAEParameters.N];        int[][] Ay = new int[params.getK()][HAETAEParameters.N];        int[][] highbits = new int[params.getK()][HAETAEParameters.N];        int[] lsb = new int[HAETAEParameters.N];        int[] c = new int[HAETAEParameters.N];        int[] chat = new int[HAETAEParameters.N];        int[][] cs1 = new int[params.getL()][HAETAEParameters.N];        int[][] cs2 = new int[params.getK()][HAETAEParameters.N];        int[][] h = new int[params.getK()][HAETAEParameters.N];        int[][] lb_z1 = new int[params.getL()][HAETAEParameters.N];        int[][] hb_z1 = new int[params.getL()][HAETAEParameters.N];        long reject1, reject2;        long b0SqLn2 = ((long)(params.getB0() * params.getB0())) * params.getLn() * params.getLn();        long b1SqLn2 = ((long)(params.getB1() * params.getB1())) * params.getLn() * params.getLn();        while (true)        {
            // 1. Sample y1, y2 and b from hyperball
            counter = polyfixveclkSampleHyperball(y1, y2, b, seedbuf, counter);

            // 2. Round y1 and y2
            polyfixveclRound(z1rnd, y1);
            polyfixveckRound(z2rnd, y2);

            // 3. Compute Ay = A1 * NTT(z1rnd) + 2 * z2rnd (mod Q)
            int[] z1rnd0 = (int[])z1rnd[0].clone();
            polyveclNtt(z1rnd);
            polymatklPointwiseMontgomery(Ay, A1, z1rnd);
            polyveckInvnttTomont(Ay);
            polyveckDouble(z2rnd);
            polyveckAdd(Ay, Ay, z2rnd);

            // 4. Recover mod 2Q
            polyveckPolyFromcrt(Ay, Ay, z1rnd0);
            polyveckFreeze2q(Ay);

            // 5. HighBits of Ay
            polyveckHighbitsHint(highbits, Ay);

            // 6. LSB of z1rnd0
            polyLsb(lsb, z1rnd0);

            // 7. Pack highbits and LSB
            packVecHighbits(buf, 0, highbits);
            packPolyLsb(buf, params.getPolyveckHighbitsPackedBytes(), lsb);

            // 8. Generate challenge c
            polyChallenge(c, buf, mu);

            // 9. Compute cs = c * s
            cs1[0] = (int[])c.clone();
            chat = (int[])c.clone();
            polyNtt(chat);

            for (int i = 1; i < params.getL(); i++)
            {
                polyPointwiseMontgomery(cs1[i], chat, s1[i - 1]);
                polyInvnttTomont(cs1[i]);
            }
            polyveckPolyPointwiseMontgomery(cs2, s2, chat);
            polyveckInvnttTomont(cs2);

            // 10. z = y + (-1)^b * cs
            polyveclCneg(cs1, b[0] & 1);
            polyveckCneg(cs2, b[0] & 1);
            polyfixveclAdd(z1, y1, cs1);
            polyfixveckAdd(z2, y2, cs2);

            // 11. Rejection checks
            long normZ = polyfixveclkSqnorm2(z1, z2);
            reject1 = (b1SqLn2 - normZ) >>> 63;
            reject1 &= 1;

            int[][] z1tmp = new int[params.getL()][HAETAEParameters.N];
            int[][] z2tmp = new int[params.getK()][HAETAEParameters.N];
            polyfixveclDouble(z1tmp, z1);
            polyfixveckDouble(z2tmp, z2);
            polyfixfixveclSub(z1tmp, z1tmp, y1);
            polyfixfixveckSub(z2tmp, z2tmp, y2);

            long norm2z_y = polyfixveclkSqnorm2(z1tmp, z2tmp);
            reject2 = (norm2z_y - b0SqLn2) >>> 63;
            reject2 &= 1;
            reject2 &= (b[0] & 0x02) >>> 1;

            if ((reject1 | reject2) != 0)
            {
                continue;
            }

            // 12. Make hint
            polyfixveclRound(z1rnd, z1);
            polyfixveckRound(z2rnd, z2);

            polyveckDouble(z2rnd);
            int[][] htmp = new int[params.getK()][HAETAEParameters.N];
            polyveckSub(htmp, Ay, z2rnd);
            polyveckFreeze2q(htmp);
            polyveckHighbitsHint(htmp, htmp);
            polyveckSub(h, highbits, htmp);
            polyveckCaddDQ2ALPHA(h);

            // 13. Decompose z1rnd and pack signature
            polyveclLowbits(lb_z1, z1rnd);
            polyveclHighbits(hb_z1, z1rnd);

            // Reset sig buffer before each packSig attempt (it ORs the
            // challenge bits and the previous attempt's bytes would linger).
            java.util.sig.fill((byte)0);

            if (packSig(sig, c, lb_z1, hb_z1, h) == 0)
            {
                return params.getCryptoBytes();
            }
            // Packing failed (signature too big); retry with new sample.
        }
    }

    public func polyDecomposedUnpack(a: Array<Int64>, buf: Array<Int8>, off: Int64) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = buf[off + i]
        // sign extension automatically happens when byte is promoted to int
    }
    }

    static public func ransDecInit(state: Array<Int64>, ptr: Array<Int64>, buf: Array<Int8>): Int64 {
    let p: Int64 = ptr[0]
    if (p + 4 > buf.size) {
        return 1; // not enough data
    }
    let x: Int64 = (buf[p] & 0xFF)            | ((buf[p + 1] & 0xFF) << 8)            | ((buf[p + 2] & 0xFF) << 16)            | ((buf[p + 3] & 0xFF) << 24)
    //TODO
    //TODO
    //        if (x < RANS_BYTE_L || x >= (RANS_BYTE_L << 8))
    //        {
    //            return 1; // state out of allowed range
    //        }
    ptr[0] = p + 4
    state[0] = x
    return 0
    }

    static public func ransDecGet(state: Int64, scaleBits: Int64): Int64 {
    return state & ((1 << scaleBits) - 1)
    }

    static public func ransDecAdvance(state: Array<Int64>, ptr: Array<Int64>, buf: Array<Int8>, endIdx: Int64, start: Int64, freq: Int64, scaleBits: Int64) {
    let mask: Int64 = (1 << scaleBits) - 1
    let x: Int64 = state[0]
    x = freq * (x >>> scaleBits) + (x & mask) - start
    // Renormalize: read bytes while x < RANS_BYTE_L
    NS_BYTE_L        if (x < RANS_BYTE_L && ptr[0] < endIdx)        {
            int p = ptr[0];
            do
            {
                x = (x << 8) | (buf[p++] & 0xFF);
            }
            while (x < RANS_BYTE_L && p < endIdx);
            ptr[0] = p;
        }
    state[0] = x
    }

    static public func ransDecAdvanceSymbol(state: Array<Int64>, ptr: Array<Int64>, buf: Array<Int8>, endIdx: Int64, sym: RansDecSymbol, scaleBits: Int64) {
    ransDecAdvance(state, ptr, buf, endIdx, sym.start, sym.freq, scaleBits)
    }

    static public func ransDecVerify(state: Int64): Int64 {
    return (if((state == RANS_BYTE_L)) { 0 } else { 1 })
    }

    public func decodeHbZ1(hbZ1: Array<Int64>, buf: Array<Int8>, sizeIn: Int64): Int64 {
    let sizeHbZ1: Int64 = HAETAEParameters.N * params.getL()
    let state: Array<Int64> = Array<Int64>(1)
    let ptr: Array<Int64> = Array<Int64>(1)
    ptr[0] = 0
    let endIdx: Int64 = sizeIn
    if (ransDecInit(state, ptr, buf) != 0) {
        return 1
    }
    for (i in 0..sizeHbZ1) {
        let bucket: Int64 = ransDecGet(state[0], SCALE_BITS)
        let s: Int64 = params.getSymbolH_z1()[bucket]
        if (s >= params.getM_hb_z1()) {
            return 1
        }
        hbZ1[i] = s - params.getOffset_hb_z1()
        ransDecAdvanceSymbol(state, ptr, buf, endIdx, params.getDsyms_hb_z1()[s], SCALE_BITS)
    }
    if (ransDecVerify(state[0]) != 0) {
        return 1
    }
    if (ptr[0] != sizeIn) {
        return 1
    }
    return 0
    }

    public func decodeH(h: Array<Int64>, buf: Array<Int8>, sizeIn: Int64): Int64 {
    let sizeH: Int64 = HAETAEParameters.N * params.getK()
    let state: Array<Int64> = Array<Int64>(1)
    let ptr: Array<Int64> = Array<Int64>(1)
    ptr[0] = 0
    let endIdx: Int64 = sizeIn
    if (ransDecInit(state, ptr, buf) != 0) {
        return 1
    }
    let symbolH: Array<Int16> = params.getSymbolH()
    // Need to add this getter to HAETAEParameters
    let dsyms: Array<RansDecSymbol> = params.getDsyms_h()
    for (i in 0..sizeH) {
        let bucket: Int64 = ransDecGet(state[0], SCALE_BITS)
        let s: Int64 = symbolH[bucket]
        if (s >= params.getM_h()) {
            return 1
        }
        let tmp: Int64 = (if((H_CUT < s)) { (s + params.getOffset_h()) } else { s })
        h[i] = tmp
        ransDecAdvanceSymbol(state, ptr, buf, endIdx, dsyms[s], SCALE_BITS)
    }
    if (ransDecVerify(state[0]) != 0) {
        return 1
    }
    if (ptr[0] != sizeIn) {
        return 1
    }
    return 0
    }

    public func unpackSig(c: Array<Int64>, lowbitsZ1: Array<Array<Int64>>, highbitsZ1: Array<Array<Int64>>, h: Array<Array<Int64>>, sig: Array<Int8>): Int64 {
    let offset: Int64 = 0
    // 1. Unpack challenge c (N bits → N/8 bytes)
    /8 bytes)        for (int i = 0
    i < HAETAEParameters.N
    i++)        {
            c[i] = (sig[offset + i / 8] >> (i % 8)) & 1;
        }
    // 2. Unpack low bits of z1 (L polynomials, each N signed bytes)
    offset += HAETAEParameters.N / 8;ed bytes)        for (int i = 0; i < params.getL(); i++)        {
            polyDecomposedUnpack(lowbitsZ1[i], sig, offset + HAETAEParameters.N * i);
        }
    // 3. Read compressed sizes (1 byte offset each)
    // Check overall size
    offset += params.getL() * HAETAEParameters.N;set each)        int sizeEncHbZ1 = (sig[offset] & 0xFF) + params.getBaseEncHbZ1();        int sizeEncH = (sig[offset + 1] & 0xFF) + params.getBaseEncH();        offset += 2;rall size        int minTotal = 2 + params.getL() * HAETAEParameters.N + HAETAEParameters.SEED_BYTES            + sizeEncH + sizeEncHbZ1;        if (params.getCryptoBytes() < minTotal)        {
            return 1;
        }
    // 4. Decode highbits of z1
    its of z1        int[] flatHbZ1 = new int[HAETAEParameters.N * params.getL()];        byte[] encHbZ1 = new byte[sizeEncHbZ1];        Array::copyOf(sig,  sizeEncHbZ1);        if (decodeHbZ1(flatHbZ1, encHbZ1, sizeEncHbZ1) != 0)        {
            return 1;
        }
    // Reshape into 2D array
    2D array        for (int i = 0; i < params.getL(); i++)        {
            Array::copyOf(flatHbZ1,  HAETAEParameters.N);
        }
    // 5. Decode hint h
    offset += sizeEncHbZ1;de hint h        int[] flatH = new int[HAETAEParameters.N * params.getK()];        byte[] encH = new byte[sizeEncH];        Array::copyOf(sig,  sizeEncH);        if (decodeH(flatH, encH, sizeEncH) != 0)        {
            return 1;
        }
    for (i in 0..params.getK()) {
        Array::copyOf(flatH,  HAETAEParameters.N)
    }
    // 6. Verify zero padding
    offset += sizeEncH;o padding        for (int i = offset; i < params.getCryptoBytes(); i++)        {
            if (sig[i] != 0)
            {
                return 1;
            }
        }
    return 0
    }

    public func polyCompose(a: Array<Int64>, ha: Array<Int64>, la: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = ha[i] * 256 + la[i]
    }
    }

    public func polyveclSqnorm2(a: Array<Array<Int64>>): Int64 {
    let ret: Int64 = 0
    for (i in 0..params.getL()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = a[i][j]
            ret += coeff * coeff
        }
    }
    return ret
    }

    public func polyveckSqnorm2(b: Array<Array<Int64>>): Int64 {
    let ret: Int64 = 0
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = b[i][j]
            ret += coeff * coeff
        }
    }
    return ret
    }

    public func polyveckCsubDQ2ALPHA(v: Array<Array<Int64>>) {
    let maxHint: Int64 = (HAETAEParameters.DQ - 2) / params.getAlphaHint()
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            let coeff: Int64 = v[i][j]
            // if coeff >= maxHint, subtract maxHint
            subtract maxHint                int mask = ~((coeff - maxHint) >> 31)
            v[i][j] = coeff - (mask & maxHint)
        }
    }
    }

    public func polyveckMulAlpha(v: Array<Array<Int64>>, u: Array<Array<Int64>>) {
    let alpha: Int64 = params.getAlphaHint()
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] = u[i][j] * alpha
        }
    }
    }

    public func polyveckReduce2q(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        polyReduce2q(v[i])
    }
    }

    public func polyReduce2q(a: Array<Int64>) {
    for (i in 0..HAETAEParameters.N) {
        a[i] = reduce32_2q(a[i])
    }
    }

    public func reduce32_2q(a: Int64): Int64 {
    // Use DQREC (precomputed reciprocal for 2Q)
    // Centered representation: if r >= Q, subtract 2Q (i.e., r - 2Q)
    for 2Q)        long t = ((long)a * DQREC) >> 32;        long r = a - t * HAETAEParameters.DQ;               // -4Q < r < 4Q        r += (r >> 31) & (HAETAEParameters.DQ * 2);         // 0 <= r < 4Q        r -= ~((r - HAETAEParameters.DQ) >> 31) & HAETAEParameters.DQ; // 0 <= r < 2Q r - 2Q)        r -= ~((r - HAETAEParameters.Q) >> 31) & HAETAEParameters.DQ;        return (int)r
    }

    public func polyveckDiv2(v: Array<Array<Int64>>) {
    for (i in 0..params.getK()) {
        for (j in 0..HAETAEParameters.N) {
            v[i][j] >>= 1
        }
    }
    }

    public func cryptoSignVerifyInternal(sig: Array<Int8>, m: Array<Int8>, pre: Array<Int8>, vk: Array<Int8>): Bool {
    // 1. Check signature length
    e length        if (sig.size != params.getCryptoBytes())        {
            return false;
        }
    // Buffers
    / Buffers        byte[] buf = new byte[params.getPolyveckHighbitsPackedBytes() + HAETAEParameters.POLYC_PACKED_BYTES]
    let mu: Array<Int8> = Array<Int8>(HAETAEParameters.SEED_BYTES)
    // Matrix A1 (K × L)
    1 (K × L)        int[][][] A1 = new int[params.getK()][params.getL()][HAETAEParameters.N]
    // Vectors and polynomials
    lynomials        int[][] highz = new int[params.getL()][HAETAEParameters.N]
    // high bits of z1
    int[][] lowz = new int[params.getL()][HAETAEParameters.N]
    // low bits of z1
    int[][] z1 = new int[params.getL()][HAETAEParameters.N]
    // reconstructed z1
    int[][] h = new int[params.getK()][HAETAEParameters.N]
    // hint vector
    int[][] highbits = new int[params.getK()][HAETAEParameters.N]
    int[][] w = new int[params.getK()][HAETAEParameters.N]
    int[][] z2 = new int[params.getK()][HAETAEParameters.N]
    let c: Array<Int64> = Array<Int64>(HAETAEParameters.N)
    let cprime: Array<Int64> = Array<Int64>(HAETAEParameters.N)
    let wprime: Array<Int64> = Array<Int64>(HAETAEParameters.N)
    // 2. Unpack public key → build matrix A1
    matrix A1        unpackVk(A1, vk)
    // 3. Unpack signature
    signature        if (unpackSig(c, lowz, highz, h, sig) != 0)        {
            return false;
        }
    // 4. Compose z1 = 256 * highz + lowz
    hz + lowz        for (int i = 0; i < params.getL(); i++)        {
            polyCompose(z1[i], highz[i], lowz[i]);
        }
    // 5. Compute squared norm of z1 and w' = LSB(z1[0] - c)
    1[0] - c)        long sqnorm2 = polyveclSqnorm2(z1);        int[] z1_0 = z1[0];        for (int i = 0
    i < HAETAEParameters.N
    i++)        {
            wprime[i] = (z1_0[i] - c[i]) & 1;   // LSB of difference
        }
    // 6. A1 * NTT(z1)   (mod Q)
    // 7. Recover A1 * z1 mod 2Q using CRT
    // 8. w1 = HighBits(highbits)
    // 9. Recover \tilde{z}_2
    (mod Q)        polyveclNtt(z1);        polymatklPointwiseMontgomery(highbits, A1, z1);        polyveckInvnttTomont(highbits);using CRT        polyveckPolyFromcrt(highbits, highbits, wprime);        polyveckFreeze2q(highbits);highbits)        polyveckHighbitsHint(w, highbits);        polyveckAdd(w, w, h);        polyveckCsubDQ2ALPHA(w);ilde{z}
    // Add wprime to the first polynomial of z2
    _2        polyveckMulAlpha(z2, w);        polyveckSub(z2, z2, highbits);al of z2        for (int i = 0; i < HAETAEParameters.N; i++)        {
            z2[0][i] += wprime[i];
        }
    // 10. Check final norm
    polyveckReduce2q(z2);        polyveckDiv2(z2);inal norm        if (sqnorm2 + polyveckSqnorm2(z2) > params.getB2Sq())        {
            return false;
        }
    // 11. Compute challenge c' and compare
    // mu = H(pk, pre, m)
    d compare        packVecHighbits(buf, 0, w);        packPolyLsb(buf, params.getPolyveckHighbitsPackedBytes(), wprime);, pre, m)        SHAKEDigest shake = new SHAKEDigest(256);        shake.update(vk, 0, params.getPublicKeyBytes());        if (pre != null)        {
            shake.update(pre, 0, pre.size);
        }
    // Compare c and c'
    shake.update(m, 0, m.size);        shake.doFinal(mu, 0, HAETAEParameters.SEED_BYTES);        polyChallenge(cprime, buf, mu); c and c'
        return Arrays.areEqual(c, cprime)
    }

}