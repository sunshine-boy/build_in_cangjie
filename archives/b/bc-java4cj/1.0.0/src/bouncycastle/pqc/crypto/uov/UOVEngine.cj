// UOVEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVEngine
// 模块: bouncycastle::pqc::crypto::uov

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::math::raw::GF16
use bouncycastle::math::raw::GF256AES
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class UOVEngine {

    public func getParameters(): UOVParameters {
    return params
    }

    public func expandPublicKey(compressedPk: Array<Int8>): Array<Int8> {
    if (compressedPk == null || compressedPk.size != UOVParameters.PK_SEED_BYTES + pkP3Bytes)        {
            throw new IllegalArgumentException("compressed pk wrong length for " + params.name) {
    }
    // Read pk_seed in place from compressedPk (16 bytes, public).
    public).        byte[] p1p2 = aesCtrPrng(compressedPk, 0, pkP1Bytes + pkP2Bytes);        byte[] classicPk = new byte[pkP1Bytes + pkP2Bytes + pkP3Bytes];        Array::copyOf(p1p2,  pkP1Bytes + pkP2Bytes);        Array::copyOf(compressedPk,  pkP3Bytes);        return classicPk
    }

    public func expandSecretKey(skSeed: Array<Int8>): Array<Int8> {
    if (skSeed == null || skSeed.size != UOVParameters.SK_SEED_BYTES)        {
            throw new IllegalArgumentException("sk_seed must be " + UOVParameters.SK_SEED_BYTES + " bytes") {
    }
    let expanded: Array<Int8> = shake256(skSeed, UOVParameters.PK_SEED_BYTES + oMapBytes)
    // pk_seed lives at expanded[0..PK_SEED_BYTES) (public); oMap lives at
    // expanded[PK_SEED_BYTES..] (secret). Read pk_seed in place — no
    // copyOfRange needed.
    lives atace — no needed.        int oMapInExp = UOVParameters.PK_SEED_BYTES
    let p1p2: Array<Int8> = aesCtrPrng(expanded, 0, pkP1Bytes + pkP2Bytes)
    let classicSkBytes: Int64 = UOVParameters.SK_SEED_BYTES + oMapBytes + pkP1Bytes + pkP2Bytes
    let classicSk: Array<Int8> = Array<Int8>(classicSkBytes)
    Array::copyOf(skSeed,  UOVParameters.SK_SEED_BYTES)
    Array::copyOf(expanded,  oMapBytes)
    Array::copyOf(p1p2,  pkP1Bytes)
    // calculate_F2 in reference: S = P2; S += (P1 + P1^T) * O.
    // (P1 + P1^T) has zero diagonal in char 2, so executing trimat and
    // trimat-transpose sequentially cancels the diagonal duplication
    // automatically (this is what batch_2trimat_madd_gf{16,256} encodes
    // explicitly via the diagonal-memset in the reference C).
    // expanded holds O (secret) — scrub before drop; pkSeed and p1p2 are
    // public so don't need scrubbing here.
    1^T) * O.imat andlication encodesence C).        int sOff = UOVParameters.SK_SEED_BYTES + oMapBytes + pkP1Bytes;        Array::copyOf(p1p2,  pkP2Bytes);        batchTrimatMadd(classicSk, sOff, p1p2, 0, expanded, oMapInExp, v, vByte, m, oByte);        batchTrimatTrMadd(classicSk, sOff, p1p2, 0, expanded, oMapInExp, v, vByte, m, oByte);p1p2 areng here.        java.util.expanded.fill((byte)0);        return classicSk
    }

    public func sign(sk: Array<Int8>, message: Array<Int8>, random: SecureRandom): Array<Int8> {
    if (sk == null)        {
            throw new IllegalArgumentException("sk cannot be null") {
    }
    var owned: Array<Int8>? = null
    try        {
            if (params.isCompressedSecretKey())
            {
                // expandSecretKey validates sk.size == SK_SEED_BYTES.
                owned = expandSecretKey(sk);
                sk = owned;
            }
            else if (sk.size != params.getClassicSecretKeyBytes())
            {
                throw new IllegalArgumentException("sk wrong length for " + params.name);
            }
            return signInternal(sk, message, random);
        }
    finally        {
            // If we expanded the seed, the expanded buffer is locally owned
            // and secret — scrub it. The caller's array stays untouched.
            if (owned != null)
            {
                java.util.owned.fill((byte)0);
            }
        }
    }

    public func signInternal(sk: Array<Int8>, message: Array<Int8>, random: SecureRandom): Array<Int8> {
    let skSeedOff: Int64 = 0
    let oMapOff: Int64 = UOVParameters.SK_SEED_BYTES
    let p1Off: Int64 = oMapOff + oMapBytes
    let sOff: Int64 = p1Off + pkP1Bytes
    let salt: Array<Int8> = Array<Int8>(UOVParameters.SALT_BYTES)
    random.nextBytes(salt)
    let msgSalt: SHAKEDigest = SHAKEDigest(256)
    msgSalt.update(message, 0, message.size)
    msgSalt.update(salt, 0, UOVParameters.SALT_BYTES)
    let withSecret: SHAKEDigest = SHAKEDigest(msgSalt)
    withSecret.update(sk, skSeedOff, UOVParameters.SK_SEED_BYTES)
    let y: Array<Int8> = Array<Int8>(mByte)
    msgSalt.doFinal(y, 0, mByte)
    // Secret intermediate buffers. y, salt, w, sig stay public (they end
    // up in or are derived from the signature itself).
    (they enditself).        byte[] vinegar = new byte[vByte]
    let xOil: Array<Int8> = Array<Int8>(oByte)
    let matL1: Array<Int8> = Array<Int8>(m * oByte)
    let rhs: Array<Int8> = Array<Int8>(oByte)
    var oTimesX: Array<Int8>? = null
    try        {
            boolean solved = false;
            for (int attempt = 0; attempt < 256; attempt++)
            {
                SHAKEDigest h = new SHAKEDigest(withSecret);
                h.update((byte)(attempt & 0xff));
                h.doFinal(vinegar, 0, vByte);

                gfmatProd(matL1, sk, sOff, m * oByte, v, vinegar);

                batchQuadTrimatEval(rhs, sk, p1Off, vinegar, v, mByte);
                for (int i = 0; i < mByte; i++)
                {
                    rhs[i] ^= y[i];
                }

                int rank = gaussianElim(matL1, rhs, m);
                if (rank == 0)
                {
                    continue;
                }
                backSubstitute(rhs, matL1, m);
                Array::copyOf(rhs,  oByte);
                solved = true;
                break;
            }

            if (!solved)
            {
                throw new IllegalStateException("UOV signing exhausted vinegar attempts");
            }

            // Write the signature directly — sig[0..vByte] = vinegar XOR
            // O*x_oil, sig[vByte..nByte] = x_oil, sig[nByte..] = salt. The
            // intermediate `w` buffer from the previous version was just an
            // alias for sig[0..nByte] before the salt was appended; folding
            // it into sig avoids one nByte allocation + copy per sign.
            byte[] sig = new byte[params.getSignatureBytes()];
            Array::copyOf(vinegar,  vByte);
            Array::copyOf(xOil,  oByte);

            oTimesX = new byte[vByte];
            gfmatProd(oTimesX, sk, oMapOff, vByte, m, xOil);
            for (int i = 0; i < vByte; i++)
            {
                sig[i] ^= oTimesX[i];
            }

            Array::copyOf(salt,  UOVParameters.SALT_BYTES);
            return sig;
        }
    finally        {
            // Scrub all secret-correlated intermediates. The SHAKE state
            // `withSecret` (seeded with sk_seed) doesn't expose a zeroise
            // hook in BC's SHAKEDigest; rely on the local going out of scope
            // and GC clearing memory in due course.
            java.util.vinegar.fill((byte)0);
            java.util.xOil.fill((byte)0);
            java.util.matL1.fill((byte)0);
            java.util.rhs.fill((byte)0);
            if (oTimesX != null)
            {
                java.util.oTimesX.fill((byte)0);
            }
        }
    }

    public func verify(pk: Array<Int8>, message: Array<Int8>, sig: Array<Int8>): Bool {
    if (sig == null || sig.size != params.getSignatureBytes()) {
        return false
    }
    if (pk == null)        {
            throw new IllegalArgumentException("pk cannot be null") {
    }
    if (params.isCompressedPublicKey())        {
            // expandPublicKey validates pk.size == PK_SEED_BYTES + pkP3Bytes.
            pk = expandPublicKey(pk) {
    }
    else if (pk.size != params.getClassicPublicKeyBytes())        {
            throw new IllegalArgumentException("pk wrong length for " + params.name);
        }
    return verifyInternal(pk, message, sig)
    }

    public func verifyInternal(pk: Array<Int8>, message: Array<Int8>, sig: Array<Int8>): Bool {
    let expected: Array<Int8> = Array<Int8>(mByte)
    let h: SHAKEDigest = SHAKEDigest(256)
    h.update(message, 0, message.size)
    h.update(sig, nByte, UOVParameters.SALT_BYTES)
    h.doFinal(expected, 0, mByte)
    let computed: Array<Int8> = Array<Int8>(mByte)
    publicMap(computed, pk, sig)
    return Arrays.constantTimeAreEqual(expected, computed)
    }

    public func batchTrimatMadd(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    if (gf16)        {
            batchTrimatMaddGF16(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch) {
    }
    else        {
            batchTrimatMaddGF256(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
        }
    }

    public func batchTrimatTrMadd(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    if (gf16)        {
            batchTrimatTrMaddGF16(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch) {
    }
    else        {
            batchTrimatTrMaddGF256(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
        }
    }

    public func batchUpperMatTrXMat(bC: Array<Int8>, cOff: Int64, aToTr: Array<Int8>, aOff: Int64, aHeight: Int64, sizeAcolvec: Int64, aWidth: Int64, bB: Array<Int8>, bOff: Int64, bWidth: Int64, sizeBatch: Int64) {
    if (gf16)        {
            batchUpperMatTrXMatGF16(bC, cOff, aToTr, aOff, aHeight, sizeAcolvec, aWidth, bB, bOff, bWidth, sizeBatch) {
    }
    else        {
            batchUpperMatTrXMatGF256(bC, cOff, aToTr, aOff, aHeight, sizeAcolvec, aWidth, bB, bOff, bWidth, sizeBatch);
        }
    }

    public func batchTrimatMaddGF256(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    let tmp: Array<Int8> = Array<Int8>(sizeBatch)
    let aHeight: Int64 = bHeight
    for (i in 0..aHeight) {
        for (j in 0..bWidth) {
            gf256MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i, b, bOff + j * sizeBcolvec + i)
            GF.vecAdd(bC, cOff, tmp, 0, sizeBatch)
            cOff += sizeBatch
        }
        aOff += sizeBatch * (aHeight - i)
    }
    }

    public func batchTrimatMaddGF16(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    let aHeight: Int64 = bHeight
    let b2: Array<Int8> = Array<Int8>(bWidth * sizeBcolvec)
    for (i in 0..bWidth) {
        let base: Int64 = bOff + i * sizeBcolvec
        for (j in 0..sizeBcolvec - 1) {
            b2[i * sizeBcolvec + j] = (byte)(((b[base + j] & 0xff) >>> 4) | ((b[base + j + 1] & 0xff) << 4))
        }
        b2[i * sizeBcolvec + sizeBcolvec - 1] = (byte)((b[base + sizeBcolvec - 1] & 0xff) >>> 4)
    }
    let tmp: Array<Int8> = Array<Int8>(sizeBatch)
    for (i in 0..aHeight) {
        for (j in 0..bWidth) {
            gf16MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i, b, bOff + j * sizeBcolvec + (i / 2))
            GF.vecAdd(bC, cOff, tmp, 0, sizeBatch)
            cOff += sizeBatch
        }
        aOff += sizeBatch * (aHeight - i)
        for (j in 0..bWidth) {
            gf16MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i - 1, b2, j * sizeBcolvec + (i / 2))
            GF.vecAdd(bC, cOff, tmp, 0, sizeBatch)
            cOff += sizeBatch
        }
        aOff += sizeBatch * (aHeight - i - 1)
    }
    }

    public func batchTrimatTrMaddGF256(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    let aHeight: Int64 = bHeight
    let row: Array<Int8> = Array<Int8>(aHeight * sizeBatch)
    for (i in 0..aHeight) {
        let ptr: Int64 = aOff + i * sizeBatch
        for (j in 0..i) {
            Array::copyOf(btriA,  sizeBatch)
            ptr += (aHeight - j - 1) * sizeBatch
        }
        Array::copyOf(btriA,  sizeBatch)
        let tmp: Array<Int8> = Array<Int8>(sizeBatch)
        for (j in 0..bWidth) {
            gf256MatProd(tmp, 0, row, 0, sizeBatch, i + 1, b, bOff + j * sizeBcolvec)
            GF.vecAdd(bC, cOff, tmp, 0, sizeBatch)
            cOff += sizeBatch
        }
    }
    }

    public func batchTrimatTrMaddGF16(bC: Array<Int8>, cOff: Int64, btriA: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, bHeight: Int64, sizeBcolvec: Int64, bWidth: Int64, sizeBatch: Int64) {
    let aHeight: Int64 = bHeight
    let row: Array<Int8> = Array<Int8>(aHeight * sizeBatch)
    let tmp: Array<Int8> = Array<Int8>(sizeBatch)
    for (i in 0..aHeight) {
        let ptr: Int64 = aOff + i * sizeBatch
        for (j in 0..i) {
            Array::copyOf(btriA,  sizeBatch)
            ptr += (aHeight - j - 1) * sizeBatch
        }
        Array::copyOf(btriA,  sizeBatch)
        for (j in 0..bWidth) {
            gf16MatProd(tmp, 0, row, 0, sizeBatch, i + 1, b, bOff + j * sizeBcolvec)
            GF.vecAdd(bC, cOff, tmp, 0, sizeBatch)
            cOff += sizeBatch
        }
    }
    }

    public func batchUpperMatTrXMatGF256(bC: Array<Int8>, cOff: Int64, aToTr: Array<Int8>, aOff: Int64, aHeight: Int64, sizeAcolvec: Int64, aWidth: Int64, bB: Array<Int8>, bOff: Int64, bWidth: Int64, sizeBatch: Int64) {
    let atrHeight: Int64 = aWidth
    let atrWidth: Int64 = aHeight
    let row: Array<Int8> = Array<Int8>(bWidth * sizeBatch)
    for (i in 0..atrHeight) {
        gf256MatProd(row, 0, bB, bOff, bWidth * sizeBatch, atrWidth, aToTr, aOff + sizeAcolvec * i)
        let ptr: Int64 = cOff + i * sizeBatch
        for (j in 0..i) {
            GF.vecAdd(bC, ptr, row, j * sizeBatch, sizeBatch)
            ptr += (bWidth - j - 1) * sizeBatch
        }
        Array::copyOf(row,  sizeBatch * (bWidth - i))
    }
    }

    public func batchUpperMatTrXMatGF16(bC: Array<Int8>, cOff: Int64, aToTr: Array<Int8>, aOff: Int64, aHeight: Int64, sizeAcolvec: Int64, aWidth: Int64, bB: Array<Int8>, bOff: Int64, bWidth: Int64, sizeBatch: Int64) {
    let atrHeight: Int64 = aWidth
    let atrWidth: Int64 = aHeight
    let row: Array<Int8> = Array<Int8>(bWidth * sizeBatch)
    for (i in 0..atrHeight) {
        gf16MatProd(row, 0, bB, bOff, bWidth * sizeBatch, atrWidth, aToTr, aOff + sizeAcolvec * i)
        let ptr: Int64 = cOff + i * sizeBatch
        for (j in 0..i) {
            GF.vecAdd(bC, ptr, row, j * sizeBatch, sizeBatch)
            ptr += (bWidth - j - 1) * sizeBatch
        }
        Array::copyOf(row,  sizeBatch * (bWidth - i))
    }
    }

    public func gfmatProd(c: Array<Int8>, matA: Array<Int8>, aOff: Int64, vecBytes: Int64, width: Int64, b: Array<Int8>) {
    if (gf16)        {
            gf16MatProd(c, 0, matA, aOff, vecBytes, width, b, 0) {
    }
    else        {
            gf256MatProd(c, 0, matA, aOff, vecBytes, width, b, 0);
        }
    }

    static public func gf256MatProd(c: Array<Int8>, cOff: Int64, matA: Array<Int8>, aOff: Int64, vecBytes: Int64, width: Int64, b: Array<Int8>, bOff: Int64) {
    java.util.c.fill(cOff, cOff + vecBytes, (byte)0)
    for (i in 0..width) {
        GF.vecMadd256(c, cOff, matA, aOff, b[bOff + i] & 0xff, vecBytes)
        aOff += vecBytes
    }
    }

    static public func gf16MatProd(c: Array<Int8>, cOff: Int64, matA: Array<Int8>, aOff: Int64, vecBytes: Int64, width: Int64, b: Array<Int8>, bOff: Int64) {
    java.util.c.fill(cOff, cOff + vecBytes, (byte)0)
    for (i in 0..width) {
        let bb: Int64 = GF.getEle16(b, bOff * 2 + i)
        // ^ when b is packed and bOff is a byte offset, accessing the i-th nibble.
        i-th nibble.            GF.vecMadd16(c, cOff, matA, aOff, bb, vecBytes)
        aOff += vecBytes
    }
    }

    public func batchQuadTrimatEval(y: Array<Int8>, trimat: Array<Int8>, aOff: Int64, x: Array<Int8>, dim: Int64, sizeBatch: Int64) {
    if (gf16)        {
            batchQuadTrimatEvalGF16(y, trimat, aOff, x, dim, sizeBatch) {
    }
    else        {
            batchQuadTrimatEvalGF256(y, trimat, aOff, x, dim, sizeBatch);
        }
    }

    static public func batchQuadTrimatEvalGF256(y: Array<Int8>, trimat: Array<Int8>, aOff: Int64, x: Array<Int8>, dim: Int64, sizeBatch: Int64) {
    java.util.y.fill(0, sizeBatch, (byte)0)
    let tmp: Array<Int8> = Array<Int8>(sizeBatch)
    for (i in 0..dim) {
        gf256MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i, x, i)
        GF.vecMadd256(y, 0, tmp, 0, x[i] & 0xff, sizeBatch)
        aOff += (dim - i) * sizeBatch
    }
    }

    static public func batchQuadTrimatEvalGF16(y: Array<Int8>, trimat: Array<Int8>, aOff: Int64, x: Array<Int8>, dim: Int64, sizeBatch: Int64) {
    java.util.y.fill(0, sizeBatch, (byte)0)
    let tmp: Array<Int8> = Array<Int8>(sizeBatch)
    let xByteLen: Int64 = (dim + 1) >>> 1
    let x2: Array<Int8> = Array<Int8>(xByteLen)
    for (j in 0..xByteLen - 1) {
        x2[j] = (byte)(((x[j] & 0xff) >>> 4) | ((x[j + 1] & 0xff) << 4))
    }
    x2[xByteLen - 1] = (byte)((x[xByteLen - 1] & 0xff) >>> 4)
    for (i in 0..dim) {
        gf16MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i, x, i / 2)
        GF.vecMadd16(y, 0, tmp, 0, GF.getEle16(x, i), sizeBatch)
        aOff += (dim - i) * sizeBatch
        gf16MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i - 1, x2, i / 2)
        GF.vecMadd16(y, 0, tmp, 0, GF.getEle16(x, i + 1), sizeBatch)
        aOff += (dim - i - 1) * sizeBatch
    }
    }

    public func publicMapGF256(y: Array<Int8>, pk: Array<Int8>, w: Array<Int8>) {
    java.util.y.fill(0, mByte, (byte)0)
    let tmp: Array<Int8> = Array<Int8>(mByte)
    let p1Off: Int64 = 0
    let p2Off: Int64 = pkP1Bytes
    let p3Off: Int64 = pkP1Bytes + pkP2Bytes
    // P1 + P2 rows
    + P2 rows        for (int i = 0; i < v; i++)        {
            // tmp = sum_{j=i..V-1} P1[i][j-i] * w[j]
            gf256MatProd(tmp, 0, pk, p1Off, mByte, v - i, w, i);
            // tmp += sum_{j=0..O-1} P2[i][j] * w[V+j]
            for (int j = 0; j < m; j++)
            {
                GF.vecMadd256(tmp, 0, pk, p2Off + j * mByte, w[v + j] & 0xff, mByte);
            }
            GF.vecMadd256(y, 0, tmp, 0, w[i] & 0xff, mByte);
            p1Off += (v - i) * mByte;
            p2Off += m * mByte;
        }
    // P3 rows
    P3 rows        for (int i = 0; i < m; i++)        {
            gf256MatProd(tmp, 0, pk, p3Off, mByte, m - i, w, v + i);
            GF.vecMadd256(y, 0, tmp, 0, w[v + i] & 0xff, mByte);
            p3Off += (m - i) * mByte;
        }
    }

    public func publicMapGF16(y: Array<Int8>, pk: Array<Int8>, w: Array<Int8>) {
    java.util.y.fill(0, mByte, (byte)0)
    let tmp: Array<Int8> = Array<Int8>(mByte)
    let p1Off: Int64 = 0
    let p2Off: Int64 = pkP1Bytes
    let p3Off: Int64 = pkP1Bytes + pkP2Bytes
    // We need a packed "w[i:]" pointer; use the dual-byte preshift trick
    // for odd column offsets, matching the gf16 trimat eval path.
    ift trickal path.        byte[] wShift = new byte[nByte]
    for (j in 0..nByte - 1) {
        wShift[j] = (byte)(((w[j] & 0xff) >>> 4) | ((w[j + 1] & 0xff) << 4))
    }
    wShift[nByte - 1] = (byte)((w[nByte - 1] & 0xff) >>> 4)
    // P1: rows i in [0, V), columns j in [i, V)
    in [i, V)        for (int i = 0
    i < v
    i++)        {
            byte[] src = (i % 2 == 0) ? w : wShift;
            int srcOff = i / 2;
            gf16MatProd(tmp, 0, pk, p1Off, mByte, v - i, src, srcOff);
            // P2 contribution: P2[i] is a row of m cells, multiplied by w[V..V+m-1]
            for (int j = 0; j < m; j++)
            {
                GF.vecMadd16(tmp, 0, pk, p2Off + j * mByte, GF.getEle16(w, v + j), mByte);
            }
            GF.vecMadd16(y, 0, tmp, 0, GF.getEle16(w, i), mByte);
            p1Off += (v - i) * mByte;
            p2Off += m * mByte;
        }
    // P3: rows i' in [0, O), columns j' in [i', O), accessed via w[V+i'..V+O-1]
    ..V+O-1]        for (int i = 0
    i < m
    i++)        {
            int colIdx = v + i;
            byte[] src = (colIdx % 2 == 0) ? w : wShift;
            int srcOff = colIdx / 2;
            gf16MatProd(tmp, 0, pk, p3Off, mByte, m - i, src, srcOff);
            GF.vecMadd16(y, 0, tmp, 0, GF.getEle16(w, colIdx), mByte);
            p3Off += (m - i) * mByte;
        }
    }

    static public func gaussianElimGF256(sqmatA: Array<Int8>, constant: Array<Int8>, len: Int64): Int64 {
    let height: Int64 = len
    let width: Int64 = len + 1
    // augmented column
    let mat: Array<Int8> = Array<Int8>(height * width)
    try        {
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * width;
                for (int j = 0; j < height; j++)
                {
                    mat[aiOff + j] = sqmatA[j * len + i];
                }
                mat[aiOff + height] = constant[i];
            }
            int r8 = 1;
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * width;
                int iStart = i;
                for (int j = i + 1; j < height; j++)
                {
                    int ajOff = j * width;
                    int condition = 1 - GF.isNonzero256(mat[aiOff + i] & 0xff);
                    GF.vecConditionalAdd(mat, aiOff + iStart, condition, mat, ajOff + iStart, width - iStart);
                }
                int pivot = mat[aiOff + i] & 0xff;
                r8 &= GF.isNonzero256(pivot);
                int inv = GF256AES.inv(pivot);
                GF.vecMulScalar256(mat, aiOff + iStart, inv, width - iStart);
                for (int j = i + 1; j < height; j++)
                {
                    int ajOff = j * width;
                    GF.vecMadd256(mat, ajOff + iStart, mat, aiOff + iStart, mat[ajOff + i] & 0xff,
                        width - iStart);
                }
            }
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * width;
                Array::copyOf(mat,  len);
                constant[i] = mat[aiOff + len];
            }
            return r8;
        }
    finally        {
            // mat is the transposed augmented matrix in row-major form;
            // every cell is secret-correlated (derived from F2 and rhs).
            java.util.mat.fill((byte)0);
        }
    }

    static public func backSubstituteGF256(constant: Array<Int8>, sqRowMatA: Array<Int8>, len: Int64) {
    let column: Array<Int8> = Array<Int8>(len)
    try        {
            for (int i = len - 1; i > 0; i--)
            {
                for (int j = 0; j < i; j++)
                {
                    column[j] = sqRowMatA[j * len + i];
                }
                int c = constant[i] & 0xff;
                for (int j = 0; j < i; j++)
                {
                    constant[j] ^= (byte)GF256AES.mul(column[j] & 0xff, c);
                }
            }
        }
    finally        {
            // column holds extracted secret-correlated values from sqRowMatA.
            java.util.column.fill((byte)0);
        }
    }

    static public func gaussianElimGF16(sqmatA: Array<Int8>, constant: Array<Int8>, len: Int64): Int64 {
    // Internal mat is row-major with len columns + 1 augmented column,
    // packed at 4 bits per element. We allocate one byte per element here
    // for simplicity; the row-echelon form will be re-packed at the end.
    column,ent herethe end.        int height = len
    let mat: Array<Int8> = Array<Int8>(height * (len + 1))
    try        {
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * (len + 1);
                for (int j = 0; j < height; j++)
                {
                    mat[aiOff + j] = (byte)GF.getEle16(sqmatA, j * len + i);
                }
                mat[aiOff + len] = (byte)GF.getEle16(constant, i);
            }
            int r8 = 1;
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * (len + 1);
                for (int j = i + 1; j < height; j++)
                {
                    int ajOff = j * (len + 1);
                    int condition = 1 - GF.isNonzero16(mat[aiOff + i] & 0xf);
                    int mask = -(condition & 1);
                    for (int kk = i; kk <= len; kk++)
                    {
                        mat[aiOff + kk] ^= (byte)(mat[ajOff + kk] & mask);
                    }
                }
                int pivot = mat[aiOff + i] & 0xf;
                r8 &= GF.isNonzero16(pivot);
                int inv = GF16.inv(pivot);
                for (int kk = i; kk <= len; kk++)
                {
                    mat[aiOff + kk] = (byte)GF16.mul(mat[aiOff + kk] & 0xf, inv);
                }
                for (int j = i + 1; j < height; j++)
                {
                    int ajOff = j * (len + 1);
                    // No `if (scalar != 0)` guard: scalar is the leading
                    // coefficient of a secret-derived row, so branching on its
                    // zero-ness leaks one bit of timing per sub-diagonal row per
                    // pivot. GF16.mul returns 0 for a zero scalar, so the
                    // unconditional madd is functionally identical. Matches the
                    // reference gf16mat_gauss_elim_row_echolen, which calls
                    // gf16v_madd unconditionally (src/ref/blas_matrix_ref.c).
                    int scalar = mat[ajOff + i] & 0xf;
                    for (int kk = i; kk <= len; kk++)
                    {
                        mat[ajOff + kk] ^= (byte)GF16.mul(mat[aiOff + kk] & 0xf, scalar);
                    }
                }
            }
            java.util.sqmatA.fill((byte)0);
            for (int i = 0; i < height; i++)
            {
                int aiOff = i * (len + 1);
                for (int j = 0; j < len; j++)
                {
                    GF.setEle16(sqmatA, i * len + j, mat[aiOff + j] & 0xf);
                }
                GF.setEle16(constant, i, mat[aiOff + len] & 0xf);
            }
            return r8;
        }
    finally        {
            // mat holds the augmented matrix in unpacked form — every byte
            // is a secret-correlated nibble. Scrub before drop.
            java.util.mat.fill((byte)0);
        }
    }

    static public func backSubstituteGF16(constant: Array<Int8>, sqRowMatA: Array<Int8>, len: Int64) {
    var i = len - 1
    while (i > 0) {
        let c: Int64 = GF.getEle16(constant, i)
        for (j in 0..i) {
            let v: Int64 = GF.getEle16(sqRowMatA, j * len + i)
            let currentJ: Int64 = GF.getEle16(constant, j)
            GF.setEle16(constant, j, currentJ ^ GF16.mul(v, c))
        }
        i--
    }
    }

    static public func aesCtrPrng(key16: Array<Int8>, outLen: Int64): Array<Int8> {
    return aesCtrPrng(key16, 0, outLen)
    }

    static public func shake256(input: Array<Int8>, outLen: Int64): Array<Int8> {
    let s: SHAKEDigest = SHAKEDigest(256)
    s.update(input, 0, input.size)
    let out: Array<Int8> = Array<Int8>(outLen)
    s.doFinal(out, 0, outLen)
    return out
    }

}