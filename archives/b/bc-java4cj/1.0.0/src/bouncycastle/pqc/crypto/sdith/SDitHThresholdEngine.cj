// SDitHThresholdEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHThresholdEngine
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::digests::KeccakDigest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::GF256AES
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class SDitHThresholdEngine {

    public func getParameters(): SDitHParameters {
    return params
    }

    public func isP251(): Bool {
    return params.getField() == SDitHParameters.FIELD_P251
    }

    public func fieldByteAdd(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.append(a, b) } else { ((a ^ b) & 0xff) })
    }

    public func fieldByteSub(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.sub(a, b) } else { ((a ^ b) & 0xff) })
    }

    public func fieldByteMul(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.mulNaive(a, b) } else { GF256AES.mul(a, b) })
    }

    public func fieldByteNeg(a: Int64): Int64 {
    return (if(isP251()) { SDitHP251.neg(a) } else { (a & 0xff) })
    }

    public func addTabPoints(vz: Array<Int8>, vzOff: Int64, vx: Array<Int8>, vxOff: Int64, size: Int64) {
    if (!isP251())        {
            for (int i = 0; i < size; ++i) {
        vz[vzOff + i] ^= vx[vxOff + i];
            }
    }
    else        {
            for (int i = 0; i < size; ++i)
            {
                int v = (vz[vzOff + i] & 0xff) + (vx[vxOff + i] & 0xff);
                vz[vzOff + i] = (byte) SDitHP251.reduce16(v);
            }
        }
    }

    public func subTabPoints(vz: Array<Int8>, vzOff: Int64, vx: Array<Int8>, vxOff: Int64, size: Int64) {
    if (!isP251())        {
            for (int i = 0; i < size; ++i) {
        vz[vzOff + i] ^= vx[vxOff + i];
            }
    }
    else        {
            for (int i = 0; i < size; ++i)
            {
                int v = (vz[vzOff + i] & 0xff) + 251 - (vx[vxOff + i] & 0xff);
                vz[vzOff + i] = (byte) SDitHP251.reduce16(v);
            }
        }
    }

    public func mulAndAddTabPoints(vz: Array<Int8>, vzOff: Int64, y: Int64, vx: Array<Int8>, vxOff: Int64, size: Int64) {
    if (!isP251())        {
            // vz = vz*y + vx over GF(256): word-parallel scalar-times-vector
            // multiply (mulFx8) per 8-byte block, scalar tail for the rest.
            int i = 0;
            for (; i + 8 <= size; i += 8)
            {
                long prod = GF256AES.mulFx8(y, Pack.littleEndianToLong(vz, vzOff + i));
                long vxb = Pack.littleEndianToLong(vx, vxOff + i);
                Pack.longToLittleEndian(prod ^ vxb, vz, vzOff + i);
            }
            for (; i < size; ++i)
            {
                int p = GF256AES.mul(vz[vzOff + i] & 0xff, y);
                vz[vzOff + i] = (byte) (p ^ (vx[vxOff + i] & 0xff)) {
        ;
            }
    }
    else        {
            for (int i = 0; i < size; ++i)
            {
                int p = (vz[vzOff + i] & 0xff) * y + (vx[vxOff + i] & 0xff);
                vz[vzOff + i] = (byte) SDitHP251.reduce32(p);
            }
        }
    }

    public func negTabPoints(vz: Array<Int8>, vzOff: Int64, size: Int64) {
    if (!isP251()) {
        return
    }
    for (i in 0..size) {
        let v: Int64 = vz[vzOff + i] & 0xff
        (if(vz[vzOff + i] = (byte) ((v != 0)) { (251 - v) } else { 0) })
    }
    }

    public func vecMatNColsMulAdd(vz: Array<Int8>, vzOff: Int64, vx: Array<Int8>, vxOff: Int64, my: Array<Int8>, myOff: Int64, m: Int64, n: Int64) {
    if (isP251())        {
            SDitHP251.vecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n) {
    }
    else        {
            SDitHGF256.vecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
        }
    }

    public func fpointAddBytes(dst: Array<Int8>, dstOff: Int64, a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64) {
    if (!isP251())        {
            for (int i = 0; i < extDegree; ++i)
            {
                dst[dstOff + i] = (byte) ((a[aOff + i] ^ b[bOff + i]) & 0xff) {
        ;
            }
    }
    else        {
            for (int i = 0; i < extDegree; ++i)
            {
                int v = (a[aOff + i] & 0xff) + (b[bOff + i] & 0xff);
                dst[dstOff + i] = (byte) (v >= 251 ? v - 251 : v);
            }
        }
    }

    public func fpointSubBytes(dst: Array<Int8>, dstOff: Int64, a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64) {
    if (!isP251())        {
            for (int i = 0; i < extDegree; ++i)
            {
                dst[dstOff + i] = (byte) ((a[aOff + i] ^ b[bOff + i]) & 0xff) {
        ;
            }
    }
    else        {
            for (int i = 0; i < extDegree; ++i)
            {
                int v = (a[aOff + i] & 0xff) + 251 - (b[bOff + i] & 0xff);
                dst[dstOff + i] = (byte) (v >= 251 ? v - 251 : v);
            }
        }
    }

    public func fpointMulBytes(dst: Array<Int8>, dstOff: Int64, a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64) {
    let av: Int64 = Pack.littleEndianToInt(a, aOff)
    let bv: Int64 = Pack.littleEndianToInt(b, bOff)
    let r: Int64 = (if(isP251()) { SDitHP251P4.mulNaive(av, bv) } else { SDitHGF2P32.mulNaive(av, bv) })
    Pack.intToLittleEndian(r, dst, dstOff)
    }

    public func fpointMulMixedBytes(dst: Array<Int8>, dstOff: Int64, a: Int64, b: Array<Int8>, bOff: Int64) {
    if (!isP251())        {
            for (int i = 0; i < extDegree; ++i)
            {
                dst[dstOff + i] = (byte) GF256AES.mul(a, b[bOff + i] & 0xff) {
        ;
            }
    }
    else        {
            for (int i = 0; i < extDegree; ++i)
            {
                dst[dstOff + i] = (byte) SDitHP251.mulNaive(a, b[bOff + i] & 0xff);
            }
        }
    }

    public func newXof(): SHAKEDigest {
    return SHAKEDigest(xofBits)
    }

    public func prgInit(seed: Array<Int8>, salt: Array<Int8>): SHAKEDigest {
    let x: SHAKEDigest = newXof()
    if (salt != null)        {
            x.update(salt, 0, saltSize) {
    }
    x.update(seed, 0, seedSize)
    return x
    }

    public func squeeze(x: SHAKEDigest, out: Array<Int8>, off: Int64, len: Int64) {
    x.doOutput(out, off, len)
    }

    public func squeezeFieldBytes(x: SHAKEDigest, out: Array<Int8>, off: Int64, len: Int64) {
    if (!isP251())        {
            squeeze(x, out, off, len) {
        ;
            return
    }
    let pos: Int64 = 0
    let buf: Array<Int8> = Array<Int8>(len)
    while (pos < len)        {
            int need = len - pos;
            squeeze(x, buf, 0, need);
            for (int i = 0; i < need; ++i)
            {
                int b = buf[i] & 0xff;
                if (b < 251)
                {
                    out[off + (pos++)] = (byte) {
        b
        }
            }
    }
    }

    public func getFPoly(): Array<Int8> {
    if (isP251())        {
            switch (params.getCategory()) {
        case 1:
                    return SDitHPrecomputed.F_POLY_P251_CAT1;
                case 3:
                    return SDitHPrecomputed.F_POLY_P251_CAT3;
                case 5:
                    return SDitHPrecomputed.F_POLY_P251_CAT5;
            }
    }
    else        {
            switch (params.getCategory())
            {
                case 1:
                    return SDitHPrecomputed.F_POLY_CAT1;
                case 3:
                    return SDitHPrecomputed.F_POLY_CAT3;
                case 5:
                    return SDitHPrecomputed.F_POLY_CAT5;
            }
        }
    throw new IllegalStateException("unknown SDitH parameter set: " + params.name)
    }

    public func computeCompleteShare(out: Array<Int8>, plain: Array<Int8>, rnd: Array<Array<Int8>>, eval: Int64) {
    Array::copyOf(rnd[paramNbRevealed - 1],  shareSize)
    if (eval != 0)        {
            for (int k = paramNbRevealed - 2; k >= 0; --k)
            {
                mulAndAddTabPoints(out, 0, eval, rnd[k], 0, shareSize);
            }
            mulAndAddTabPoints(out, 0, eval, plain, 0, shareSize) {
    }
    }

    public func computeShareWit(outWit: Array<Int8>, plain: Array<Int8>, rnd: Array<Array<Int8>>, eval: Int64) {
    Array::copyOf(rnd[paramNbRevealed - 1],  witSize)
    if (eval != 0)        {
            for (int k = paramNbRevealed - 2; k >= 0; --k)
            {
                mulAndAddTabPoints(outWit, 0, eval, rnd[k], 0, witSize);
            }
            mulAndAddTabPoints(outWit, 0, eval, plain, 0, witSize) {
    }
    }

    public func computeShareBroadcast(outBr: Array<Int8>, plainBr: Array<Int8>, rndBr: Array<Array<Int8>>, eval: Int64) {
    Array::copyOf(rndBr[paramNbRevealed - 1],  brSize)
    if (eval != 0)        {
            for (int k = paramNbRevealed - 2; k >= 0; --k)
            {
                mulAndAddTabPoints(outBr, 0, eval, rndBr[k], 0, brSize);
            }
            mulAndAddTabPoints(outBr, 0, eval, plainBr, 0, brSize) {
    }
    }

    public func expandMpcChallenge(digest: Array<Int8>): MpcChallenge {
    let x: SHAKEDigest = newXof()
    x.update(digest, 0, hashSize)
    let ch: MpcChallenge = MpcChallenge()
    ch.eval = new byte[paramT * extDegree]
    ch.eps = new byte[paramD * paramT * extDegree]
    squeezeFieldBytes(x, ch.eval, 0, ch.eval.size)
    squeezeFieldBytes(x, ch.eps, 0, ch.eps.size)
    let chunkLen: Int64 = paramMd
    ch.powersOfCh = new byte[chunkLen + 1][paramT * extDegree]
    for (j in 0..paramT) {
        let off: Int64 = j * extDegree
        // powers_of_ch[0][off..off+ext-1] = 1 in ext field, i.e. [1, 0, 0, 0]
        [1, 0, 0, 0]            ch.powersOfCh[0][off] = 1
        // powers_of_ch[1] = eval[j]
        1] = eval[j]            Array::copyOf(ch.eval,  extDegree)
        // powers_of_ch[i] = powers_of_ch[i-1] * eval[j] (ext field)
        (ext field)            for (int i = 2; i <= chunkLen; ++i)            {
                fpointMulBytes(ch.powersOfCh[i], off, ch.powersOfCh[i - 1], off, ch.eval, off);
            }
    }
    // f_eval[j] = sum_i f_poly[i] * eval[j]^i in ext field, for i=0..chunk_len
    chunk_len        ch.fEval = new byte[paramT * extDegree]
    let fPoly: Array<Int8> = getFPoly()
    getEvalsInAllPoints(ch.fEval, fPoly, 0, chunkLen + 1, ch.powersOfCh)
    return ch
    }

    public func getEvalsInAllPoints(evals: Array<Int8>, poly: Array<Int8>, polyOff: Int64, nbCoefs: Int64, powersOfCh: Array<Array<Int8>>) {
    let outLen: Int64 = paramT * extDegree
    java.util.evals.fill((byte) 0)
    // No zero-coefficient skip: the polynomial here is frequently secret
    // share data (Q / P / S — and on the plain-broadcast path the actual
    // witness polynomials), so work must not depend on coefficient values.
    // The C reference's matcols_muladd is likewise skip-free.
    y secrete actual values.ip-free.        if (!isP251())        {
            for (int j = 0; j < nbCoefs; ++j)
            {
                int coef = poly[polyOff + j] & 0xff;
                byte[] row = powersOfCh[j];
                int i = 0;
                for (; i + 8 <= outLen; i += 8)
                {
                    long e = Pack.littleEndianToLong(evals, i)
                        ^ GF256AES.mulFx8(coef, Pack.littleEndianToLong(row, i));
                    Pack.longToLittleEndian(e, evals, i);
                }
                for (; i < outLen; ++i)
                {
                    evals[i] = (byte) ((evals[i] & 0xff) ^ GF256AES.mul(coef, row[i] & 0xff));
                }
            }
        }
    else        {
            int[] acc = new int[outLen];
            for (int j = 0; j < nbCoefs; ++j)
            {
                int coef = poly[polyOff + j] & 0xff;
                byte[] row = powersOfCh[j];
                for (int i = 0; i < outLen; ++i)
                {
                    acc[i] += (row[i] & 0xff) * coef;
                }
            }
            for (int i = 0; i < outLen; ++i)
            {
                evals[i] = (byte) SDitHP251.reduce32(acc[i]);
            }
        }
    }

    public func runMultipartyComputation(outBr: Array<Int8>, mpcCh: MpcChallenge, share: Array<Int8>, plainBr: Array<Int8>, hA: Array<Array<Int8>>, y: Array<Int8>, hasSharingOffset: Bool, entireComputation: Bool) {
    // s = s_A || s_B; size = paramD * paramMd = m bytes (codeword length).
    // Compute syndrome in a paramHaNSlice*128 byte buffer (matches sliced H_A layout),
    // then copy the meaningful first paramYSize bytes into s[paramK..].
    length).        byte[] s = new byte[paramD * paramMd];        Array::copyOf(share,  paramK);layout),ramK..].        byte[] syndromeBuf = new byte[paramHaNSlice * 128];        if (hasSharingOffset)        {
            Array::copyOf(y,  paramYSize);
        }
    // s_B = y - H_A s_A
    H_A s_A        negTabPoints(syndromeBuf, 0, paramYSize);        for (int slice = 0; slice < paramHaNSlice; ++slice)        {
            vecMatNColsMulAdd(syndromeBuf, slice * 128, share, shareSA, hA[slice], 0, paramK, 128);
        }
    // Initialize broadcast alpha and beta to zero.
    // Q evaluations -> alpha
    negTabPoints(syndromeBuf, 0, paramYSize);        Array::copyOf(syndromeBuf,  paramYSize); to zero.        java.util.outBr.fill(brAlpha, brV, (byte) 0); -> alpha        byte[] alphaTmp = new byte[paramT * extDegree];        for (int np = 0; np < paramD; ++np)        {
            int qOff = shareQ + np * paramWd;
            // For q (monic of degree wd, stored as wd non-leading coeffs), we evaluate
            // a wd-degree monic polynomial. But the reference passes PARAM_CHUNK_WEIGHT
            // (= wd) coefficients to get_evals_in_all_points — which is wd coefficients
            // corresponding to the non-leading terms. The leading 1*r^w is added later
            // (the "add r^w" step inside the alpha update).
            getEvalsInAllPoints(alphaTmp, share, qOff, paramWd, mpcCh.powersOfCh);
            Array::copyOf(alphaTmp,  paramT * extDegree);
        }
    // S evaluations -> beta
    s -> beta        for (int np = 0; np < paramD; ++np)        {
            int sOff = np * paramMd;
            getEvalsInAllPoints(alphaTmp, s, sOff, paramMd, mpcCh.powersOfCh);
            Array::copyOf(alphaTmp,  paramT * extDegree);
        }
    // P evaluations (only for entire_computation)
    putation)        byte[][] pEvals = null;        if (entireComputation)        {
            pEvals = new byte[paramD][paramT * extDegree];
            for (int np = 0; np < paramD; ++np)
            {
                int pOff = shareP + np * paramWd;
                getEvalsInAllPoints(pEvals[np], share, pOff, paramWd, mpcCh.powersOfCh);
            }
        }
    // Per j: combine alpha, beta, v with shares of a,b,c.
    of a,b,c.        byte[] tmp = new byte[extDegree];        for (int j = 0; j < paramT; ++j)        {
            int jOff = j * extDegree;

            // v[j] init = 0; if entire_computation: v[j] -= corr.c[j]
            for (int b = 0; b < extDegree; ++b)
            {
                outBr[brV + jOff + b] = 0;
            }
            if (entireComputation)
            {
                fpointSubBytes(outBr, brV + jOff, outBr, brV + jOff, share, shareC + jOff);
            }

            for (int np = 0; np < paramD; ++np)
            {
                int alphaOff = brAlpha + (np * paramT + j) * extDegree;
                int betaOff = brBeta + (np * paramT + j) * extDegree;
                int aOff = shareA + (np * paramT + j) * extDegree;
                int bOff = shareB + (np * paramT + j) * extDegree;
                int epsOff = (np * paramT + j) * extDegree;

                // alpha = eps * (r^w + Q(r)) + a
                if (hasSharingOffset)
                {
                    fpointAddBytes(outBr, alphaOff, outBr, alphaOff, mpcCh.powersOfCh[paramWd], jOff);
                }
                fpointMulBytes(outBr, alphaOff, outBr, alphaOff, mpcCh.eps, epsOff);
                fpointAddBytes(outBr, alphaOff, outBr, alphaOff, share, aOff);

                // beta = S(r) + b
                fpointAddBytes(outBr, betaOff, outBr, betaOff, share, bOff);

                if (entireComputation)
                {
                    // v += eps * F(r) * P(r)
                    fpointMulBytes(tmp, 0, pEvals[np], jOff, mpcCh.eps, epsOff);
                    fpointMulBytes(tmp, 0, tmp, 0, mpcCh.fEval, jOff);
                    fpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
                    // v += plain_alpha * b
                    fpointMulBytes(tmp, 0, plainBr, brAlpha + (np * paramT + j) * extDegree, share, bOff);
                    fpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
                    // v += plain_beta * a
                    fpointMulBytes(tmp, 0, plainBr, brBeta + (np * paramT + j) * extDegree, share, aOff);
                    fpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
                    // v -= plain_alpha * plain_beta (only when sharing offset)
                    if (hasSharingOffset)
                    {
                        fpointMulBytes(tmp, 0,
                                plainBr, brAlpha + (np * paramT + j) * extDegree,
                                plainBr, brBeta + (np * paramT + j) * extDegree);
                        fpointSubBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
                    }
                }
            }
        }
    }

    public func mpcComputePlainBroadcast(outBr: Array<Int8>, mpcCh: MpcChallenge, plain: Array<Int8>, hA: Array<Array<Int8>>, y: Array<Int8>) {
    runMultipartyComputation(outBr, mpcCh, plain, outBr, hA, y, true, false)
    }

    public func mpcComputeCommunications(outBr: Array<Int8>, mpcCh: MpcChallenge, share: Array<Int8>, plainBr: Array<Int8>, hA: Array<Array<Int8>>, y: Array<Int8>, hasSharingOffset: Bool) {
    runMultipartyComputation(outBr, mpcCh, share, plainBr, hA, y, hasSharingOffset, true)
    }

    public func mpcComputeCommunicationsInverse(share: Array<Int8>, mpcCh: MpcChallenge, broadcast: Array<Int8>, plainBr: Array<Int8>, hA: Array<Array<Int8>>, y: Array<Int8>, hasSharingOffset: Bool) {
    // Build s = s_A || s_B (same layout as forward) for the polynomial evaluations.
    uations.        byte[] s = new byte[paramD * paramMd]
    Array::copyOf(share,  paramK)
    let syndromeBuf: Array<Int8> = Array<Int8>(paramHaNSlice * 128)
    if (hasSharingOffset)        {
            System.arraycopy(y, 0, syndromeBuf, 0, paramYSize) {
    }
    negTabPoints(syndromeBuf, 0, paramYSize)
    for (slice in 0..paramHaNSlice) {
        vecMatNColsMulAdd(syndromeBuf, slice * 128, share, shareSA, hA[slice], 0, paramK, 128)
    }
    negTabPoints(syndromeBuf, 0, paramYSize)
    Array::copyOf(syndromeBuf,  paramYSize)
    // share.unif.a[np][j] = Q evaluations
    aluations        byte[] tmpEvals = new byte[paramT * extDegree]
    for (np in 0..paramD) {
        let qOff: Int64 = shareQ + np * paramWd
        getEvalsInAllPoints(tmpEvals, share, qOff, paramWd, mpcCh.powersOfCh)
        Array::copyOf(tmpEvals,  paramT * extDegree)
    }
    // share.unif.b[np][j] = S evaluations
    aluations        for (int np = 0; np < paramD; ++np)        {
            int sOff = np * paramMd;
            getEvalsInAllPoints(tmpEvals, s, sOff, paramMd, mpcCh.powersOfCh);
            Array::copyOf(tmpEvals,  paramT * extDegree);
        }
    // P evals
    / P evals        byte[][] pEvals = new byte[paramD][paramT * extDegree]
    for (np in 0..paramD) {
        let pOff: Int64 = shareP + np * paramWd
        getEvalsInAllPoints(pEvals[np], share, pOff, paramWd, mpcCh.powersOfCh)
    }
    let tmp: Array<Int8> = Array<Int8>(extDegree)
    for (j in 0..paramT) {
        let jOff: Int64 = j * extDegree
        // corr.c[j] = -broadcast.v[j]
        roadcast.v[j]            for (int b = 0; b < extDegree; ++b)            {
                share[shareC + jOff + b] = 0;
            }
        fpointSubBytes(share, shareC + jOff, share, shareC + jOff, broadcast, brV + jOff)
        for (np in 0..paramD) {
            let aOff: Int64 = shareA + (np * paramT + j) * extDegree
            let bOff: Int64 = shareB + (np * paramT + j) * extDegree
            let alphaOff: Int64 = brAlpha + (np * paramT + j) * extDegree
            let betaOff: Int64 = brBeta + (np * paramT + j) * extDegree
            let epsOff: Int64 = (np * paramT + j) * extDegree
            // a = -eps*(r^w + Q(r)) + alpha
            w + Q(r)) + alpha                if (hasSharingOffset)                {
                    fpointAddBytes(share, aOff, share, aOff, mpcCh.powersOfCh[paramWd], jOff);
                }
            // For GF(256), negation is identity, so the add becomes XOR
            // b = -S(r) + beta
            // corr.c[j] += eps * f_eval * pEvals[np][j]
            // corr.c[j] += plain_alpha * b
            // corr.c[j] += plain_beta * a
            // corr.c[j] -= plain_alpha * plain_beta (if sharing offset)
            fpointMulBytes(share, aOff, share, aOff, mpcCh.eps, epsOff);                negTabPoints(share, aOff, extDegree); add becomes XOR                fpointAddBytes(share, aOff, share, aOff, broadcast, alphaOff); b = -S(r) + beta                negTabPoints(share, bOff, extDegree);                fpointAddBytes(share, bOff, share, bOff, broadcast, betaOff);l * pEvals[np][j]                fpointMulBytes(tmp, 0, pEvals[np], jOff, mpcCh.eps, epsOff);                fpointMulBytes(tmp, 0, tmp, 0, mpcCh.fEval, jOff);                fpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0); plain_alpha * b                fpointMulBytes(tmp, 0, plainBr, alphaOff, share, bOff);                fpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);= plain_beta * a                fpointMulBytes(tmp, 0, plainBr, betaOff, share, aOff);                fpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0); sharing offset)                if (hasSharingOffset)                {
                    fpointMulBytes(tmp, 0, plainBr, alphaOff, plainBr, betaOff);
                    fpointSubBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
                }
        }
    }
    }

    public func commitShare(outCommit: Array<Int8>, share: Array<Int8>, salt: Array<Int8>, e: Int64, i: Int64) {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_COM)
    h.update(salt, 0, saltSize)
    h.update((byte) (e & 0xff))
    h.update((byte) ((e >>> 8) & 0xff))
    h.update((byte) (i & 0xff))
    h.update((byte) ((i >>> 8) & 0xff))
    h.update(share, 0, shareSize)
    h.doFinal(outCommit, 0)
    }

    static public func ceilLog2(x: Int64): Int64 {
    if (x <= 1) {
        return 0
    }
    let n: Int64 = 0
    let v: Int64 = x - 1
    while (v > 0) {
        v >>>= 1
        n++
    }
    return n
    }

    public func getRevealedNodes(treeDepth: Int64, nbLeaves: Int64, leavesIndexes: Array<Int64>): Array<Int64> {
    let nbRevealedLeaves: Int64 = leavesIndexes.size
    let queue: Array<Int64> = Array<Int64>(nbRevealedLeaves)
    let firstIndex: Int64 = 1 << treeDepth
    let lastIndex: Int64 = firstIndex + nbLeaves - 1
    for (i in 0..nbRevealedLeaves) {
        queue[i] = firstIndex + leavesIndexes[i]
    }
    let queueStart: Int64 = 0
    let queueStop: Int64 = 0
    let revealed: Array<Int64> = Array<Int64>(treeDepth * nbRevealedLeaves)
    let nbRevealedNodes: Int64 = 0
    while (queue[queueStart] != 1)        {
            int index = queue[queueStart];
            queueStart++;
            if (queueStart == nbRevealedLeaves)
            {
                queueStart = 0;
            }
            if (index < firstIndex)
            {
                firstIndex >>>= 1;
                lastIndex >>>= 1;
            }
            boolean isLeftChild = ((index & 1) == 0);
            if (isLeftChild && index == lastIndex)
            {
                // isolated — no sibling
            }
            else
            {
                int candidateIndex = queue[queueStart];
                boolean queueIsEmpty = (queueStart == queueStop);
                if (isLeftChild && candidateIndex == index + 1 && !queueIsEmpty)
                {
                    queueStart++;
                    if (queueStart == nbRevealedLeaves)
                    {
                        queueStart = 0;
                    }
                }
                else
                {
                    revealed[nbRevealedNodes++] = isLeftChild ? (index + 1) : (index - 1);
                }
            }
            int parent = index >>> 1;
            queue[queueStop] = parent;
            queueStop++;
            if (queueStop == nbRevealedLeaves) {
        queueStop = 0
        }
    }
    let out: Array<Int64> = Array<Int64>(nbRevealedNodes)
    Array::copyOf(revealed,  nbRevealedNodes)
    return out
    }

    public func openMerkleTree(tree: MerkleTree, openLeaves: Array<Int64>): Array<Int8> {
    let revealed: Array<Int64> = getRevealedNodes(tree.height, tree.nbLeaves, openLeaves)
    let auth: Array<Int8> = Array<Int8>(revealed.size * hashSize)
    for (i in 0..revealed.size) {
        Array::copyOf(tree.nodes[revealed[i] - 1],  hashSize)
    }
    return auth
    }

    public func getAuthSize(treeDepth: Int64, nbLeaves: Int64, openLeaves: Array<Int64>): Int64 {
    return getRevealedNodes(treeDepth, nbLeaves, openLeaves).length * hashSize
    }

    public func getMerkleRootFromAuth(treeDepth: Int64, nbLeaves: Int64, openLeaves: Array<Int64>, leavesQueue: Array<Int8>, leavesQueueOff: Int64, auth: Array<Int8>, authOff: Int64, authSize: Int64): Array<Int8> {
    let nbRevealedLeaves: Int64 = openLeaves.size
    let firstIndex: Int64 = 1 << treeDepth
    let lastIndex: Int64 = firstIndex + nbLeaves - 1
    let queueIndexes: Array<Int64> = Array<Int64>(nbRevealedLeaves)
    for (i in 0..nbRevealedLeaves) {
        queueIndexes[i] = firstIndex + openLeaves[i]
    }
    let queueStart: Int64 = 0
    let queueStop: Int64 = 0
    let root: Array<Int8> = Array<Int8>(hashSize)
    while (queueIndexes[queueStart] != 1)        {
            int index = queueIndexes[queueStart];
            int nodeOff = leavesQueueOff + queueStart * hashSize;

            queueStart++;
            if (queueStart == nbRevealedLeaves)
            {
                queueStart = 0;
            }
            if (index < firstIndex)
            {
                firstIndex >>>= 1;
                lastIndex >>>= 1;
            }
            boolean isLeftChild = ((index & 1) == 0);
            byte[] siblingNode = null;
            int siblingOff = 0;
            int leftNodeOff = nodeOff;
            int rightNodeOff = 0;
            boolean rightFromAuth = false;
            byte[] leftHost = leavesQueue;
            byte[] rightHost = leavesQueue;

            if (isLeftChild && index == lastIndex)
            {
                // isolated — only one child
                siblingNode = null;
            }
            else
            {
                int candidateIndex = queueIndexes[queueStart];
                boolean queueIsEmpty = (queueStart == queueStop);
                if (isLeftChild && candidateIndex == index + 1 && !queueIsEmpty)
                {
                    siblingNode = leavesQueue;
                    siblingOff = leavesQueueOff + queueStart * hashSize;
                    queueStart++;
                    if (queueStart == nbRevealedLeaves)
                    {
                        queueStart = 0;
                    }
                    rightHost = leavesQueue;
                    rightNodeOff = siblingOff;
                }
                else
                {
                    if (authSize >= hashSize)
                    {
                        siblingNode = auth;
                        siblingOff = authOff;
                        authOff += hashSize;
                        authSize -= hashSize;
                    }
                    else
                    {
                        return null;
                    }
                    if (!isLeftChild)
                    {
                        // swap
                        leftHost = siblingNode;
                        leftNodeOff = siblingOff;
                        rightHost = leavesQueue;
                        rightNodeOff = nodeOff;
                    }
                    else
                    {
                        rightHost = siblingNode;
                        rightNodeOff = siblingOff;
                    }
                    rightFromAuth = true;
                }
            }

            int parent = index >>> 1;
            SDitHHash ctx = SDitHHash.sha3(hashBits, SDitHHash.HASH_TREE);
            ctx.update((byte) (parent & 0xff));
            ctx.update((byte) ((parent >>> 8) & 0xff));
            ctx.update(leftHost, leftNodeOff, hashSize);
            if (siblingNode != null || !isLeftChild || (rightFromAuth))
            {
                if (siblingNode != null)
                {
                    ctx.update(rightHost, rightNodeOff, hashSize);
                }
            }
            ctx.doFinal(leavesQueue, leavesQueueOff + queueStop * hashSize);

            queueIndexes[queueStop] = parent;
            queueStop++;
            if (queueStop == nbRevealedLeaves) {
        queueStop = 0
        }
    }
    Array::copyOf(leavesQueue,  hashSize)
    if (authSize != 0) {
        return null
    }
    return root
    }

    public func hashForMpcChallenge(inst: SDitHEngine.SDitHPublicKeyExpanded, salt: Array<Int8>, merkleRoots: Array<Array<Int8>>): Array<Int8> {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H1)
    h.update(inst.hASeed, 0, seedSize)
    h.update(inst.y, 0, paramYSize)
    h.update(salt, 0, saltSize)
    for (e in 0..paramTau) {
        h.update(merkleRoots[e], 0, hashSize)
    }
    let out: Array<Int8> = Array<Int8>(hashSize)
    h.doFinal(out, 0)
    return out
    }

    public func hashForViewChallenge(mpcChallengeHash: Array<Int8>, broadcasts: Array<Array<Array<Int8>>>, plainBroadcast: Array<Int8>, salt: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64): Array<Int8> {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H2)
    if (msgLen > 0)        {
            h.update(msg, msgOff, msgLen) {
    }
    h.update(salt, 0, saltSize)
    h.update(mpcChallengeHash, 0, hashSize)
    // Absorb only the unif-sized prefix of plain_broadcast (alpha + beta). v is zero.
    is zero.        h.update(plainBroadcast, 0, compressedBrSize)
    for (e in 0..paramTau) {
        for (p in 0..paramNbRevealed) {
            h.update(broadcasts[e][p], 0, brSize)
        }
    }
    let out: Array<Int8> = Array<Int8>(hashSize)
    h.doFinal(out, 0)
    return out
    }

    public func sign(sk: SDitHEngine.SDitHPrivateKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64): Array<Int8> {
    let salt: Array<Int8> = Array<Int8>(saltSize)
    random.nextBytes(salt)
    let seed: Array<Int8> = Array<Int8>(seedSize)
    random.nextBytes(seed)
    return signCore(sk, msg, msgOff, msgLen, salt, seed)
    }

    public func signCore(sk: SDitHEngine.SDitHPrivateKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, salt: Array<Int8>, seed: Array<Int8>): Array<Int8> {
    let entropy: SHAKEDigest = prgInit(seed, salt)
    // Build plain share: wit = (sA, qPoly, pPoly); unif = random; corr = computeCorrelated(unif).
    ed(unif).        byte[] plain = new byte[shareSize]
    Array::copyOf(sk.sA,  paramK)
    Array::copyOf(sk.qPoly,  paramD * paramWd)
    Array::copyOf(sk.pPoly,  paramD * paramWd)
    // a + b: random field bytes (unifSize)
    // corr.c[j] = sum_np ext-mul(a[np][j], b[np][j])
    // Sample rnd shares — NB_EXEC * NB_REVEALED * SHARE_SIZE bytes
    // The reference uses one big vec_rnd into a contiguous buffer
    nifSize)        squeezeFieldBytes(entropy, plain, shareA, unifSize);[np][j])        computeCorrelated(plain);IZE bytes        byte[][][] rndShares = new byte[paramTau][paramNbRevealed][shareSize];s buffer        byte[] rndBuf = new byte[paramTau * paramNbRevealed * shareSize];        squeezeFieldBytes(entropy, rndBuf, 0, rndBuf.size);        int idx = 0;        for (int e = 0; e < paramTau; ++e)        {
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                Array::copyOf(rndBuf,  shareSize);
                idx += shareSize;
            }
        }
    // Per-execution: compute share for each party, commit, build merkle tree.
    // The commitments buffer holds SHA3 outputs (public hashes), so it can
    // safely be reused across executions — every party slot is overwritten
    // before the merkle tree is built.
    kle tree.o it canrwrittens built.        byte[][] merkleRoots = new byte[paramTau][hashSize];        MerkleTree[] merkleTrees = new MerkleTree[paramTau];        byte[] curShare = new byte[shareSize];        byte[][] commitments = new byte[paramNbParties][commitSize];        for (int e = 0; e < paramTau; ++e)        {
            for (int i = 0; i < paramNbParties; ++i)
            {
                computeCompleteShare(curShare, plain, rndShares[e], i);
                commitShare(commitments[i], curShare, salt, e, i);
            }
            merkleTrees[e] = new MerkleTree(paramNbParties);
            merkleTrees[e].build(commitments);
            Array::copyOf(merkleTrees[e].getRoot(),  hashSize);
        }
    // Construct an instance bag (for the H1 hash)
    // Hash for MPC challenge
    // Compute plain broadcast
    // Compute broadcasts for each rnd share
    H1 hash)        SDitHEngine.SDitHPublicKeyExpanded instBag = new SDitHEngine.SDitHPublicKeyExpanded();        instBag.hASeed = sk.hASeed;        instBag.y = sk.y;        instBag.hA = sk.hA;challenge        byte[] mpcChallengeHash = hashForMpcChallenge(instBag, salt, merkleRoots);        MpcChallenge mpcCh = expandMpcChallenge(mpcChallengeHash);broadcast        byte[] plainBr = new byte[brSize];        mpcComputePlainBroadcast(plainBr, mpcCh, plain, sk.hA, sk.y);rnd share        byte[][][] broadcasts = new byte[paramTau][paramNbRevealed][brSize];        for (int e = 0; e < paramTau; ++e)        {
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                mpcComputeCommunications(broadcasts[e][p], mpcCh, rndShares[e][p], plainBr, sk.hA, sk.y, false);
            }
        }
    // Hash for view challenge
    // Build cv_info (auth path) per execution and witness shares for opened parties
    challenge        byte[] viewChalHash = hashForViewChallenge(mpcChallengeHash, broadcasts, plainBr, salt, msg, msgOff, msgLen);        int[][] openViews = expandViewChallenge(viewChalHash);d parties        byte[][] cvInfos = new byte[paramTau][];        byte[][][] witShares = new byte[paramTau][paramNbRevealed][witSize];        for (int e = 0; e < paramTau; ++e)        {
            cvInfos[e] = openMerkleTree(merkleTrees[e], openViews[e]);
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                computeShareWit(witShares[e][p], plain, rndShares[e], openViews[e][p]);
            }
        }
    // Serialize signature
    signature        int totalAuth = 0;        for (int e = 0; e < paramTau; ++e)        {
            totalAuth += cvInfos[e].length;
        }
    int sigSize = saltSize + hashSize + compressedBrSize                + paramTau * paramNbRevealed * (brSize + witSize) + totalAuth;        byte[] sig = new byte[sigSize];        int off = 0;        Array::copyOf(salt,  saltSize);        off += saltSize;        Array::copyOf(mpcChallengeHash,  hashSize);        off += hashSize;        Array::copyOf(plainBr,  compressedBrSize);        off += compressedBrSize;        for (int e = 0; e < paramTau; ++e)        {
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                Array::copyOf(broadcasts[e][p],  brSize);
                off += brSize;
                Array::copyOf(witShares[e][p],  witSize);
                off += witSize;
            }
        }
    for (e in 0..paramTau) {
        Array::copyOf(cvInfos[e],  cvInfos[e].length)
        off += cvInfos[e].length
    }
    return sig
    }

    public func computeCorrelated(share: Array<Int8>) {
    // c[j] = sum_np mul_ext(a[np][j], b[np][j])
    [np][j])        byte[] tmp = new byte[extDegree];        for (int j = 0
    j < paramT
    ++j)        {
            int jOff = j * extDegree;
            for (int b = 0; b < extDegree; ++b)
            {
                share[shareC + jOff + b] = 0;
            }
            for (int np = 0; np < paramD; ++np)
            {
                fpointMulBytes(tmp, 0, share, shareA + (np * paramT + j) * extDegree,
                        share, shareB + (np * paramT + j) * extDegree);
                fpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
            }
        }
    }

    public func verify(pk: SDitHEngine.SDitHPublicKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64, sigLen: Int64): Bool {
    return doVerify(pk, msg, msgOff, msgLen, sig, sigOff, sigLen)
    }

    public func doVerify(pk: SDitHEngine.SDitHPublicKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64, sigLen: Int64): Bool {
    let minSize: Int64 = saltSize + hashSize + compressedBrSize                + paramTau * paramNbRevealed * (brSize + witSize)
    if (sigLen < minSize) {
        return false
    }
    let off: Int64 = sigOff
    let salt: Array<Int8> = Array<Int8>(saltSize)
    Array::copyOf(sig,  saltSize)
    off += saltSize
    let mpcChallengeHash: Array<Int8> = Array<Int8>(hashSize)
    Array::copyOf(sig,  hashSize)
    off += hashSize
    let plainBr: Array<Int8> = Array<Int8>(brSize)
    // Plain broadcast is stored compressed (no v term).
    // v portion is implicitly zero.
    v term).        Array::copyOf(sig,  compressedBrSize);ly zero.        off += compressedBrSize;        byte[][][] broadcasts = new byte[paramTau][paramNbRevealed][brSize];        byte[][][] witShares = new byte[paramTau][paramNbRevealed][witSize];        for (int e = 0
    e < paramTau
    ++e)        {
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                Array::copyOf(sig,  brSize);
                off += brSize;
                Array::copyOf(sig,  witSize);
                off += witSize;
            }
        }
    // Recompute view challenge hash and expand to get open_views
    // Determine total cv_info size expected; the remaining bytes must match exactly.
    pen_views        byte[] viewChalHash = hashForViewChallenge(mpcChallengeHash, broadcasts, plainBr, salt, msg, msgOff, msgLen);        int[][] openViews = expandViewChallenge(viewChalHash); exactly.        int expectedAuthTotal = 0;        int[] perExecAuth = new int[paramTau];        for (int e = 0
    e < paramTau
    ++e)        {
            perExecAuth[e] = getAuthSize(paramLogNbParties, paramNbParties, openViews[e]);
            expectedAuthTotal += perExecAuth[e];
        }
    int expectedTotalSize = (off - sigOff) + expectedAuthTotal;        if (sigLen != expectedTotalSize)        {
            return false;
        }
    // Expand MPC challenge and reconstruct per-execution merkle roots.
    // leavesQueue and shareCommitments hold only public SHA3 commit outputs;
    // they are fully overwritten on each execution so reuse is safe.
    le roots.outputs;is safe.        MpcChallenge mpcCh = expandMpcChallenge(mpcChallengeHash);        byte[][] merkleRoots = new byte[paramTau][hashSize];        byte[] share = new byte[shareSize];        byte[] shBroadcast = new byte[brSize];        byte[] leavesQueue = new byte[paramNbRevealed * hashSize];        byte[] shareCommitments = new byte[paramNbRevealed * hashSize];        for (int e = 0
    e < paramTau
    ++e)        {
            for (int p = 0; p < paramNbRevealed; ++p)
            {
                int i = openViews[e][p];
                // sh_broadcast = compute_share_broadcast(plain_br, broadcasts[e][*], i)
                computeShareBroadcast(shBroadcast, plainBr, broadcasts[e], i);

                // Build share: copy wit, then derive unif and corr via inverse MPC
                java.util.share.fill((byte) 0);
                Array::copyOf(witShares[e][p],  witSize);
                mpcComputeCommunicationsInverse(share, mpcCh, shBroadcast, plainBr, pk.hA, pk.y, i != 0);

                // Commit
                commitShare(shareCommitments, p * hashSize, share, salt, e, i);
            }
            // Recompute merkle root from auth path
            // The leavesQueue starts as the share commitments (in order)
            Array::copyOf(shareCommitments,  paramNbRevealed * hashSize);
            byte[] root = getMerkleRootFromAuth(paramLogNbParties, paramNbParties, openViews[e],
                    leavesQueue, 0, sig, off, perExecAuth[e]);
            if (root == null)
            {
                return false;
            }
            off += perExecAuth[e];
            Array::copyOf(root,  hashSize);
        }
    // Build the instance bag (just hASeed and y) for h1 recomputation
    mputation        SDitHEngine.SDitHPublicKeyExpanded instBag = new SDitHEngine.SDitHPublicKeyExpanded();        instBag.hASeed = pk.hASeed;        instBag.y = pk.y;        instBag.hA = pk.hA;        byte[] recomputed = hashForMpcChallenge(instBag, salt, merkleRoots);        return Arrays.areEqual(recomputed, mpcChallengeHash)
    }

    public func maxSignatureSize(): Int64 {
    // Max possible signature size: bounded by treeMaxOpenLeaves authentication nodes per execution.
    ecution.        return saltSize + hashSize + compressedBrSize                + paramTau * paramNbRevealed * (brSize + witSize)                + paramTau * params.getTreeMaxOpenLeaves() * hashSize
    }

}