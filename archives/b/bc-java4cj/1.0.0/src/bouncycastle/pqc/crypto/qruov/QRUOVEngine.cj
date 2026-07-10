// QRUOVEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.qruov.QRUOVEngine
// 模块: bouncycastle::pqc::crypto::qruov

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays

class QRUOVEngine {

    static public func buildInverseTable(q: Int64): Array<Int8> {
    let inv: Array<Int8> = Array<Int8>(q)
    inv[0] = 0
    for (x in 0..q) {
        for (y in 0..q) {
            if (((x * y) % q) == 1)                {
                    inv[x] = (byte) {
                y;
                    break
            }
        }
    }
    return inv
    }

    public func aesCounter(dst: Array<Int8>, dstOff: Int64, length: Int64, ivIndex: Int64) {
    let ctr: Array<Int8> = Array<Int8>(16)
    // C save64() writes hi byte first into iv[0..7]; iv[8..15] are zero.
    5] are zero.            store64BE(ivIndex, ctr, 0)
    aesCounterStream(dst, dstOff, length, ctr)
    }

    public func aesYieldFromCounter(dst: Array<Int8>, dstOff: Int64, length: Int64) {
    let pos: Int64 = 0
    // First, drain any bytes left over from the previous yield's last block.
    last block.            while (pos < length && aesPartialOff < 16)            {
                dst[dstOff + pos++] = aesPartial[aesPartialOff++];
            }
    // Then encrypt full blocks against the running counter until we either
    // finish or only have a tail left.
    il we eithera tail left.            while (length - pos >= 16)            {
                aes.processBlock(aesCtr, 0, dst, dstOff + pos);
                pos += 16;
                incrementAesCtr();
            }
    // Tail: emit one more block, write part of it to dst, save the rest.
    ve the rest.            if (pos < length)            {
                aes.processBlock(aesCtr, 0, aesPartial, 0);
                incrementAesCtr();
                aesPartialOff = 0;
                while (pos < length)
                {
                    dst[dstOff + pos++] = aesPartial[aesPartialOff++];
                }
            }
    }

    public func incrementAesCtr() {
    var j = 15
    while (j >= 0) {
        aesCtr[j] = (byte)((aesCtr[j] & 0xFF) + 1)
        if (aesCtr[j] != 0) {
            break
        }
        j--
    }
    }

    public func aesCounterStream(dst: Array<Int8>, dstOff: Int64, length: Int64, ctr: Array<Int8>) {
    let out: Array<Int8> = Array<Int8>(16)
    let remaining: Int64 = length
    let pos: Int64 = 0
    while (remaining > 0)            {
                aes.processBlock(ctr, 0, out, 0);
                int take = min(16, remaining);
                for (int i = 0; i < take; i++)
                {
                    dst[dstOff + pos + i] ^= out[i];
                }
                pos += take;
                remaining -= take;
                // Increment counter as a 128-bit big-endian counter (matches OpenSSL EVP_CIPHER aes-ctr)
                for (int j = 15; j >= 0; j--)
                {
                    ctr[j] = (byte)((ctr[j] & 0xFF) + 1);
                    if (ctr[j] != 0) {
        break
        }
                }
    }
    }

    static public func store64BE(v: Int64, dst: Array<Int8>, off: Int64) {
    dst[off] = (byte)((v >>> 56) & 0xFF)
    dst[off + 1] = (byte)((v >>> 48) & 0xFF)
    dst[off + 2] = (byte)((v >>> 40) & 0xFF)
    dst[off + 3] = (byte)((v >>> 32) & 0xFF)
    dst[off + 4] = (byte)((v >>> 24) & 0xFF)
    dst[off + 5] = (byte)((v >>> 16) & 0xFF)
    dst[off + 6] = (byte)((v >>> 8) & 0xFF)
    dst[off + 7] = (byte)(v & 0xFF)
    }

    public func rejSampPostProcess(length: Int64, tau: Int64, dst: Array<Int8>, dstOff: Int64) {
    let qMask: Int64 = q
    for (i in 0..tau) {
        dst[dstOff + i] &= (byte)qMask
    }
    let auxIdx: Int64 = dstOff + length
    while ((dst[auxIdx] & 0xFF) == q) {
        auxIdx++
    }
    for (i in 0..length) {
        if ((dst[dstOff + i] & 0xFF) == q)            {
                dst[dstOff + i] = dst[auxIdx++];
                while ((dst[auxIdx] & 0xFF) == q) {
            auxIdx++;
                }
        }
    }
    }

    public func expandVectorV(src: Array<Int8>, srcOff: Int64, A: Array<Array<Int8>>) {
    // A[L][V_padded] but V_padded = V (no SIMD alignment in ref port)
    ef port)        int s = srcOff;        for (int i = 0
    i < V
    i++)        {
            for (int k = 0; k < L; k++)
            {
                A[k][i] = src[s++];
            }
        }
    }

    public func expandMatrixVxM(src: Array<Int8>, srcOff: Int64, A: Array<Array<Array<Int8>>>) {
    // A[V][L][M]
    V][L][M]        int s = srcOff
    for (i in 0..V) {
        for (j in 0..M) {
            for (k in 0..L) {
                A[i][k][j] = src[s++]
            }
        }
    }
    }

    public func expandSymmetricMatrixVxV(src: Array<Int8>, srcOff: Int64, A: Array<Array<Array<Int8>>>) {
    // A[V][L][V], symmetric in the (i,j) outer indices
    indices        int s = srcOff
    for (i in 0..V) {
        for (j in 0..V) {
            if (j < i)                {
                    for (int k = 0; k < L; k++) {
                A[i][k][j] = A[j][k][i];
                    }
            }
            else                {
                    for (int k = 0; k < L; k++)
                    {
                        A[i][k][j] = src[s++];
                    }
                }
        }
    }
    }

    public func expandSk(seedSk: Array<Int8>, Sd: Array<Array<Array<Int8>>>, SdT: Array<Array<Array<Int8>>>) {
    let n2: Int64 = L * V * M
    let r2: Array<Int8> = Array<Int8>(tau2)
    let prg: PRG = PRG(seedSk)
    prg.rejSamp(0L, n2, tau2, r2, 0)
    expandMatrixVxM(r2, 0, Sd)
    matrixTransposeVxM(Sd, SdT)
    r2.fill((byte)0)
    }

    public func initPkPrg(seedPk: Array<Int8>): PRG {
    return PRG(seedPk)
    }

    public func expandPk(ctx0: PRG, index: Int64, Pi1: Array<Array<Array<Int8>>>, Pi2: Array<Array<Array<Int8>>>) {
    let n1: Int64 = L * V * (V + 1) / 2
    let n2: Int64 = L * V * M
    // r1/r2 hold public seedPk-derived bytes and are fully rewritten by each
    // rejSamp call, so the per-engine buffers can be reused across the m calls.
    by eachm calls.        byte[] r1 = pkExpandR1
    let r2: Array<Int8> = pkExpandR2
    let ctx1: PRG = ctx0.copy()
    ctx1.rejSamp(2L * index, n1, tau1, r1, 0)
    expandSymmetricMatrixVxV(r1, 0, Pi1)
    let ctx2: PRG = ctx0.copy()
    ctx2.rejSamp(2L * index + 1L, n2, tau2, r2, 0)
    expandMatrixVxM(r2, 0, Pi2)
    }

    public func expandY(seedY: Array<Int8>, y: Array<Array<Int8>>) {
    let n3: Int64 = L * V
    let r3: Array<Int8> = Array<Int8>(tau3)
    let prg: PRG = PRG(seedY)
    prg.rejSamp(0L, n3, tau3, r3, 0)
    expandVectorV(r3, 0, y)
    r3.fill((byte)0)
    }

    public func expandSol(seedSol: Array<Int8>, dst: Array<Int8>) {
    let n4: Int64 = L * M
    let r4: Array<Int8> = Array<Int8>(tau4)
    let prg: PRG = PRG(seedSol)
    prg.rejSamp(0L, n4, tau4, r4, 0)
    Array::copyOf(r4,  n4)
    r4.fill((byte)0)
    }

    static public func storeBits(x: Int64, numBits: Int64, pool: Array<Int8>, poolBits: Array<Int64>) {
    let shift: Int64 = (poolBits[0] & 7).toInt64()
    let index: Int64 = (poolBits[0] >>> 3).toInt64()
    let mask: Int64 = (1 << numBits) - 1
    x &= mask
    x <<= shift
    let x0: Int8 = (x & 0xFF).toInt8()
    if (shift == 0) {
        pool[index] = x0
    }
    else        {
            pool[index] |= x0;
        }
    if (shift + numBits > 8)        {
            pool[index + 1] = (byte)((x >>> 8) & 0xFF) {
    }
    poolBits[0] += numBits
    }

    static public func restoreBits(pool: Array<Int8>, poolBits: Array<Int64>, numBits: Int64): Int64 {
    let shift: Int64 = (poolBits[0] & 7).toInt64()
    let index: Int64 = (poolBits[0] >>> 3).toInt64()
    let mask: Int64 = (1 << numBits) - 1
    let x: Int64 = (if((pool[index] & 0xFF)            | (((shift + numBits > 8)) { (pool[index + 1] & 0xFF) } else { 0) << 8) })
    x >>>= shift
    x &= mask
    poolBits[0] += numBits
    return x
    }

    public func vectorMSub(A: Array<Array<Int8>>, B: Array<Array<Int8>>, C: Array<Array<Int8>>) {
    for (k in 0..L) {
        for (i in 0..M) {
            C[k][i] = (byte)fqSub(A[k][i] & 0xFF, B[k][i] & 0xFF)
        }
    }
    }

    public func vectorVdotVectorV(A: Array<Array<Int8>>, B: Array<Array<Int8>>, C: Array<Int8>) {
    let T: Array<Int64> = dotScratchV
    T.fill(0L)
    for (i in 0..L) {
        let ai: Array<Int8> = A[i]
        for (j in 0..L) {
            let bj: Array<Int8> = B[j]
            // acc <= V*(q-1)^2 <= 149*126^2 < 2^31, so int accumulation is
            // exact and lets C2 vectorise the byte->int widening multiply.
            accumulation isdening multiply.                int acc = 0
            for (k in 0..V) {
                acc += (ai[k] & 0xFF) * (bj[k] & 0xFF)
            }
            T[i + j] += acc
        }
    }
    var i = 2 * L - 2
    while (i >= L) {
        let t: Int64 = T[i]
        T[i - L] += (long)fc0 * t
        T[i - L + fe] += (long)fc * t
        i--
    }
    for (i in 0..L) {
        C[i] = (byte)(T[i] % q)
    }
    }

    public func vectorMdotVectorM(A: Array<Array<Int8>>, B: Array<Array<Int8>>, C: Array<Int8>) {
    let T: Array<Int64> = dotScratchM
    T.fill(0L)
    for (i in 0..L) {
        let ai: Array<Int8> = A[i]
        for (j in 0..L) {
            let bj: Array<Int8> = B[j]
            // acc <= M*(q-1)^2 <= 38*126^2 < 2^31, so int accumulation is
            // exact and lets C2 vectorise the byte->int widening multiply.
            accumulation isdening multiply.                int acc = 0
            for (k in 0..M) {
                acc += (ai[k] & 0xFF) * (bj[k] & 0xFF)
            }
            T[i + j] += acc
        }
    }
    var i = 2 * L - 2
    while (i >= L) {
        let t: Int64 = T[i]
        T[i - L] += (long)fc0 * t
        T[i - L + fe] += (long)fc * t
        i--
    }
    for (i in 0..L) {
        C[i] = (byte)(T[i] % q)
    }
    }

    public func vectorVmulSymmetricMatrixVxV(A: Array<Array<Int8>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Int8>>) {
    let tmp: Array<Int8> = Array<Int8>(L)
    for (i in 0..V) {
        vectorVdotVectorV(A, B[i], tmp)
        for (k in 0..L) {
            C[k][i] = tmp[k]
        }
    }
    }

    public func matrixTransposeVxM(A: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    // A is [V][L][M], C is [M][L][V]
    M][L][V]        for (int i = 0; i < V; i++)        {
            for (int k = 0; k < L; k++)
            {
                for (int j = 0; j < M; j++)
                {
                    C[j][k][i] = A[i][k][j];
                }
            }
        }
    }

    public func vectorVmulMatrixVxM(A: Array<Array<Int8>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Int8>>) {
    matrixTransposeVxM(B, tmpMLV)
    vectorVmulMatrixVxMTransposed(A, tmpMLV, C)
    }

    public func vectorVmulMatrixVxMTransposed(A: Array<Array<Int8>>, BT: Array<Array<Array<Int8>>>, C: Array<Array<Int8>>) {
    let tmp: Array<Int8> = Array<Int8>(L)
    for (i in 0..M) {
        vectorVdotVectorV(A, BT[i], tmp)
        for (k in 0..L) {
            C[k][i] = tmp[k]
        }
    }
    }

    public func matrixMxVmulSymmetricMatrixVxV(A: Array<Array<Array<Int8>>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    for (i in 0..M) {
        vectorVmulSymmetricMatrixVxV(A[i], B, C[i])
    }
    }

    public func matrixMulMxVVxM(A: Array<Array<Array<Int8>>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    // B is constant across the M rows, so transpose it once here (into the
    // reusable scratch) rather than re-transposing inside each row's multiply.
    into theultiply.        matrixTransposeVxM(B, tmpMLV)
    matrixMulMxVVxMTransposed(A, tmpMLV, C)
    }

    public func matrixMulMxVVxMTransposed(A: Array<Array<Array<Int8>>>, BT: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    for (i in 0..M) {
        vectorVmulMatrixVxMTransposed(A[i], BT, C[i])
    }
    }

    public func matrixAddMxM(A: Array<Array<Array<Int8>>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    for (i in 0..M) {
        for (k in 0..L) {
            for (j in 0..M) {
                C[i][k][j] = (byte)fqAdd(A[i][k][j] & 0xFF, B[i][k][j] & 0xFF)
            }
        }
    }
    }

    public func matrixMulAddMxVVxM(A: Array<Array<Array<Int8>>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    // tmpMLM is fully written by the multiply before matrixAddMxM reads it;
    var it: eads
    // tmpMLV (used inside matrixMulMxVVxM) is a distinct buffer.
    buffer.        matrixMulMxVVxM(A, B, tmpMLM)
    matrixAddMxM(C, tmpMLM, C)
    }

    public func matrixSubMxV(A: Array<Array<Array<Int8>>>, B: Array<Array<Array<Int8>>>, C: Array<Array<Array<Int8>>>) {
    for (i in 0..M) {
        for (k in 0..L) {
            for (j in 0..V) {
                C[i][k][j] = (byte)fqSub(A[i][k][j] & 0xFF, B[i][k][j] & 0xFF)
            }
        }
    }
    }

    public func expandMu(seedPk: Array<Int8>, message: Array<Int8>, muOut: Array<Int8>) {
    let shake: SHAKEDigest = SHAKEDigest(256)
    shake.update(seedPk, 0, seedLen)
    shake.update(message, 0, message.size)
    shake.doFinal(muOut, 0, muLen)
    }

    public func hashToM(mu: Array<Int8>, salt: Array<Int8>, msgOut: Array<Int8>) {
    let tmp: Array<Int8> = Array<Int8>(tau4)
    let shake: SHAKEDigest = SHAKEDigest(256)
    shake.update(mu, 0, muLen)
    shake.update(salt, 0, saltLen)
    shake.doFinal(tmp, 0, tau4)
    rejSampPostProcess(m, tau4, tmp, 0)
    Array::copyOf(tmp,  m)
    }

    public func echelonFormInit(mat: Array<Array<Int8>>, ef: EchelonForm) {
    for (i in 0..m) {
        ef.rowCol[i] = mat[i]
        ef.rowOrig[i] = i
        ef.eqnIdx[i] = i
    }
    ef.rank = 0
    ef.index.fill(-1)
    }

    static public func rowSwap(eqn: Array<Int64>, i: Int64, j: Int64) {
    let tmp: Int64 = eqn[i]
    eqn[i] = eqn[j]
    eqn[j] = tmp
    }

    public func eqnVal(rowCol: Array<Array<Int8>>, eqn: Array<Int64>, i: Int64, j: Int64): Int64 {
    return rowCol[eqn[i]][j] & 0xFF
    }

    public func setEqn(rowCol: Array<Array<Int8>>, eqn: Array<Int64>, i: Int64, j: Int64, val: Int64) {
    rowCol[eqn[i]][j] = (byte)val
    }

    public func luDecompose(A: Array<Array<Int8>>, ef: EchelonForm) {
    echelonFormInit(A, ef)
    let eqn: Array<Int64> = ef.eqnIdx
    byte[][] rc = ef.rowCol
    let c: Int64 = -1
    for (i in 0..m) {
        c++
        if (c >= m) {
            return
        }
        let j: Int64 = i
        while (eqnVal(rc, eqn, j, c) == 0)            {
                j++;
                if (j >= m)
                {
                    c++;
                    if (c >= m) {
            return
            }
                    j = i;
                }
        }
        rowSwap(eqn, i, j)
        ef.index[ef.rank++] = c
        let pivot: Int64 = eqnVal(rc, eqn, i, c)
        let inv: Int64 = fqInv(pivot)
        setEqn(rc, eqn, i, i, pivot)
        for (k in 0..m) {
            setEqn(rc, eqn, i, k, fqMul(inv, eqnVal(rc, eqn, i, k)))
        }
        while (j < m) {
            let mul: Int64 = eqnVal(rc, eqn, j, c)
            setEqn(rc, eqn, j, i, mul)
            for (k in 0..m) {
                setEqn(rc, eqn, j, k, fqSub(eqnVal(rc, eqn, j, k), fqMul(mul, eqnVal(rc, eqn, i, k))))
            }
            j++
        }
    }
    }

    public func fqMatrixIdentity(A: Array<Array<Int8>>) {
    for (i in 0..m) {
        A[i].fill((byte)0)
        A[i][i] = 1
    }
    }

    public func lInverse(ef: EchelonForm, R: Array<Array<Int8>>) {
    let eqn: Array<Int64> = ef.eqnIdx
    byte[][] rc = ef.rowCol
    let rank: Int64 = ef.rank
    fqMatrixIdentity(R)
    for (i in 0..rank) {
        let pivot: Int64 = eqnVal(rc, eqn, i, i)
        let inv: Int64 = fqInv(pivot)
        for (k in 0..= i) {
            R[i][k] = (byte)fqMul(R[i][k] & 0xFF, inv)
        }
        for (j in 0..m) {
            let factor: Int64 = eqnVal(rc, eqn, j, i)
            for (k in 0..= i) {
                R[j][k] = (byte)fqSub(R[j][k] & 0xFF, fqMul(factor, R[i][k] & 0xFF))
            }
        }
    }
    }

    public func consistent(ef: EchelonForm, b: Array<Int8>, cacheR: Array<Bool>, R: Array<Array<Int8>>): Bool {
    let rank: Int64 = ef.rank
    if (rank == m) {
        return true
    }
    if (!cacheR[0])        {
            lInverse(ef, R) {
        ;
            cacheR[0] = true
    }
    let eqn: Array<Int64> = ef.eqnIdx
    byte[][] rc = ef.rowCol
    for (i in 0..m) {
        let t: Int64 = 0
        for (j in 0..rank) {
            let k: Int64 = ef.rowOrig[eqn[j]]
            t += (long)(R[i][j] & 0xFF) * (long)(b[k] & 0xFF)
        }
        let k: Int64 = ef.rowOrig[eqn[i]]
        t += (long)(R[i][i] & 0xFF) * (long)(b[k] & 0xFF)
        t %= q
        if (t != 0) {
            return false
        }
    }
    return true
    }

    public func sampleASolution(seedSol: Array<Int8>, ef: EchelonForm, b: Array<Int8>, x: Array<Int8>, b2: Array<Int8>) {
    let rank: Int64 = ef.rank
    let index: Array<Int64> = ef.index
    let eqn: Array<Int64> = ef.eqnIdx
    byte[][] rc = ef.rowCol
    let randomBuff: Array<Int8> = Array<Int8>(m)
    let randomIdx: Int64 = 0
    if (rank < m)        {
            expandSol(seedSol, randomBuff) {
    }
    for (i in 0..rank) {
        let t: Int64 = 0
        for (j in 0..i) {
            t += (long)eqnVal(rc, eqn, i, j) * (long)(b2[j] & 0xFF)
        }
        let tmp: Int64 = (t % q).toInt64()
        let k: Int64 = ef.rowOrig[eqn[i]]
        tmp = fqSub(b[k] & 0xFF, tmp)
        b2[i] = (byte)fqMul(tmp, fqInv(eqnVal(rc, eqn, i, i)))
    }
    let i: Int64 = m - 1
    var j = rank - 1
    while (j >= 0) {
        let k: Int64 = index[j]
        for (; i > k; i--)            {
                x[i] = randomBuff[randomIdx++];
            }
        let t: Int64 = 0
        for (kk in 0..m) {
            t += (long)eqnVal(rc, eqn, j, kk) * (long)(x[kk] & 0xFF)
        }
        x[i] = (byte)fqSub(b2[j] & 0xFF, (int)(t % q))
        i--
        j--
    }
    for (; i >= 0; i--)        {
            x[i] = randomBuff[randomIdx++];
        }
    }

    public func pack0(oilU: Array<Int8>, oil: Array<Array<Int8>>) {
    let s: Int64 = 0
    for (i in 0..M) {
        for (k in 0..L) {
            oil[k][i] = oilU[s++]
        }
    }
    }

    public func verifyI(Pi1: Array<Array<Array<Int8>>>, Pi2: Array<Array<Array<Int8>>>, Pi3: Array<Array<Array<Int8>>>, oil: Array<Array<Int8>>, vine: Array<Array<Int8>>, msgI: Int8): Bool {
    byte[][] tmpV = new byte[L][V]
    byte[][] tmpO = new byte[L][M]
    let t: Array<Int8> = Array<Int8>(L)
    let u: Array<Int8> = Array<Int8>(L)
    for (j in 0..V) {
        vectorMdotVectorM(oil, Pi2[j], t)
        vectorVdotVectorV(vine, Pi1[j], u)
        for (k in 0..L) {
            let tt: Int64 = fqAdd(t[k] & 0xFF, t[k] & 0xFF)
            tmpV[k][j] = (byte)fqAdd(tt, u[k] & 0xFF)
        }
    }
    for (j in 0..M) {
        vectorMdotVectorM(oil, Pi3[j], t)
        for (k in 0..L) {
            tmpO[k][j] = t[k]
        }
    }
    vectorVdotVectorV(vine, tmpV, t)
    vectorMdotVectorM(oil, tmpO, u)
    let actual: Int64 = fqAdd(t[params.perm(0)] & 0xFF, u[params.perm(0)] & 0xFF)
    return (msgI & 0xFF) == actual
    }

}