// SnovaEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaEngine
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::CTRModeCipher
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::math::raw::GF16
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::collection

class SnovaEngine {

    public func beTheS(target: Array<Int8>) {
    // Set all elements to 8 - (i + j) in GF16 (4-bit values)
    values)        for (int i = 0, il = 0
    i < l
    ++i, il += l)        {
            for (int j = 0; j < l; ++j)
            {
                int value = 8 - (i + j);
                target[il + j] = (byte)(value & 0x0F);  // Mask to 4 bits
            }
        }
    // Special case for rank 5
    or rank 5        if (l == 5)        {
            target[24] = (byte)9;  // Set (4,4) to 9
        }
    }

    public func be_aI(target: Array<Int8>, off: Int64, a: Int8) {
    // Ensure 'a' iss a valid 4-bit GF16 element
    element        int l1 = l + 1
    for (i in 0..l) {
        target[off] = a
    }
    }

    public func genAFqSCT(c: Array<Int8>, cOff: Int64, ptMatrix: Array<Int8>) {
    let xTemp: Array<Int64> = Array<Int64>(lsq)
    let l1: Int64 = l + 1
    // Initialize diagonal with c[0]
    ith c[0]        int cX = GF16Utils.gf16FromNibble(c[cOff])
    for (ij in 0..l) {
        xTemp[ijl1] = cX
    }
    // Process middle coefficients
    fficients        for (int i1 = 1; i1 < l - 1; i1++)        {
            cX = GF16Utils.gf16FromNibble(c[cOff + i1]);
            for (int ij = 0; ij < lsq; ij++)
            {
                xTemp[ij] ^= cX * xS[i1][ij];
            }
        }
    // Handle last coefficient with constant-time selection
    selection        int zero = GF16Utils.ctGF16IsNotZero(c[cOff + l - 1])
    let val: Int64 = zero * c[cOff + l - 1] + (1 - zero) * (15 + GF16Utils.ctGF16IsNotZero(c[cOff]) - c[cOff])
    cX = GF16Utils.gf16FromNibble((byte)val)
    for (ij in 0..lsq) {
        xTemp[ij] ^= cX * xS[l - 1][ij]
        ptMatrix[ij] = GF16Utils.gf16ToNibble(xTemp[ij])
    }
    xTemp.fill(0)
    // Secure clear
    }

    public func makeInvertibleByAddingAS(source: Array<Int8>, off: Int64) {
    if (gf16Determinant(source, off) != 0) {
        return
    }
    for (a in 0..16) {
        generateASMatrixTo(source, off, (byte)a)
        if (gf16Determinant(source, off) != 0) {
            return
        }
    }
    }

    public func gf16Determinant(matrix: Array<Int8>, off: Int64): Int8 {
    match (l)        {
        case 2:
            return determinant2x2(matrix, off);
        case 3:
            return determinant3x3(matrix, off);
        case 4:
            return determinant4x4(matrix, off);
        case 5:
            return determinant5x5(matrix, off);
        default:
            throw new IllegalStateException() {
    }
    }

    public func determinant2x2(m: Array<Int8>, off: Int64): Int8 {
    return (GF16.mul(m[off], m[off + 3]) ^ GF16.mul(m[off + 1], m[off + 2])).toInt8()
    }

    public func determinant3x3(m: Array<Int8>, off: Int64): Int8 {
    let m00: Int8 = m[off++]
    let m01: Int8 = m[off++]
    let m02: Int8 = m[off++]
    let m10: Int8 = m[off++]
    let m11: Int8 = m[off++]
    let m12: Int8 = m[off++]
    let m20: Int8 = m[off++]
    let m21: Int8 = m[off++]
    let m22: Int8 = m[off]
    return (GF16.mul(m00, GF16.mul(m11, m22) ^ GF16.mul(m12, m21)) ^            GF16.mul(m01, GF16.mul(m10, m22) ^ GF16.mul(m12, m20)) ^            GF16.mul(m02, GF16.mul(m10, m21) ^ GF16.mul(m11, m20))).toInt8()
    }

    public func determinant4x4(m: Array<Int8>, off: Int64): Int8 {
    let m00: Int8 = m[off++]
    let m01: Int8 = m[off++]
    let m02: Int8 = m[off++]
    let m03: Int8 = m[off++]
    let m10: Int8 = m[off++]
    let m11: Int8 = m[off++]
    let m12: Int8 = m[off++]
    let m13: Int8 = m[off++]
    let m20: Int8 = m[off++]
    let m21: Int8 = m[off++]
    let m22: Int8 = m[off++]
    let m23: Int8 = m[off++]
    let m30: Int8 = m[off++]
    let m31: Int8 = m[off++]
    let m32: Int8 = m[off++]
    let m33: Int8 = m[off]
    let m22xm33_m23xm32: Int8 = (GF16.mul(m22, m33) ^ GF16.mul(m23, m32)).toInt8()
    let m21xm33_m23xm31: Int8 = (GF16.mul(m21, m33) ^ GF16.mul(m23, m31)).toInt8()
    let m21xm32_m22xm31: Int8 = (GF16.mul(m21, m32) ^ GF16.mul(m22, m31)).toInt8()
    let m20xm33_m23xm30: Int8 = (GF16.mul(m20, m33) ^ GF16.mul(m23, m30)).toInt8()
    let m20xm32_m32xm30: Int8 = (GF16.mul(m20, m32) ^ GF16.mul(m22, m30)).toInt8()
    let m20xm31_m21xm30: Int8 = (GF16.mul(m20, m31) ^ GF16.mul(m21, m30)).toInt8()
    // POD -> entry[a][b] * (entry[c][d] * entry[e][f] + entry[g][h] * entry[i][j])
    y[i][j])        return (byte)(GF16.mul(m00, GF16.mul(m11, m22xm33_m23xm32) ^            GF16.mul(m12, m21xm33_m23xm31) ^ GF16.mul(m13, m21xm32_m22xm31)) ^            GF16.mul(m01, GF16.mul(m10, m22xm33_m23xm32) ^                GF16.mul(m12, m20xm33_m23xm30) ^ GF16.mul(m13, m20xm32_m32xm30)) ^            GF16.mul(m02, GF16.mul(m10, m21xm33_m23xm31) ^                GF16.mul(m11, m20xm33_m23xm30) ^ GF16.mul(m13, m20xm31_m21xm30)) ^            GF16.mul(m03, GF16.mul(m10, m21xm32_m22xm31) ^                GF16.mul(m11, m20xm32_m32xm30) ^ GF16.mul(m12, m20xm31_m21xm30)))
    }

    public func determinant5x5(m: Array<Int8>, off: Int64): Int8 {
    let m00: Int8 = m[off++]
    let m01: Int8 = m[off++]
    let m02: Int8 = m[off++]
    let m03: Int8 = m[off++]
    let m04: Int8 = m[off++]
    let m10: Int8 = m[off++]
    let m11: Int8 = m[off++]
    let m12: Int8 = m[off++]
    let m13: Int8 = m[off++]
    let m14: Int8 = m[off++]
    let m20: Int8 = m[off++]
    let m21: Int8 = m[off++]
    let m22: Int8 = m[off++]
    let m23: Int8 = m[off++]
    let m24: Int8 = m[off++]
    let m30: Int8 = m[off++]
    let m31: Int8 = m[off++]
    let m32: Int8 = m[off++]
    let m33: Int8 = m[off++]
    let m34: Int8 = m[off++]
    let m40: Int8 = m[off++]
    let m41: Int8 = m[off++]
    let m42: Int8 = m[off++]
    let m43: Int8 = m[off++]
    let m44: Int8 = m[off]
    let m10xm21_m11xm20: Int8 = (GF16.mul(m10, m21) ^ GF16.mul(m11, m20)).toInt8()
    let m10xm22_m12xm20: Int8 = (GF16.mul(m10, m22) ^ GF16.mul(m12, m20)).toInt8()
    let m10xm23_m13xm20: Int8 = (GF16.mul(m10, m23) ^ GF16.mul(m13, m20)).toInt8()
    let m10xm24_m14xm20: Int8 = (GF16.mul(m10, m24) ^ GF16.mul(m14, m20)).toInt8()
    let m11xm22_m12xm21: Int8 = (GF16.mul(m11, m22) ^ GF16.mul(m12, m21)).toInt8()
    let m11xm23_m13xm21: Int8 = (GF16.mul(m11, m23) ^ GF16.mul(m13, m21)).toInt8()
    let m11xm24_m14xm21: Int8 = (GF16.mul(m11, m24) ^ GF16.mul(m14, m21)).toInt8()
    let m12xm23_m13xm22: Int8 = (GF16.mul(m12, m23) ^ GF16.mul(m13, m22)).toInt8()
    let m12xm24_m14xm22: Int8 = (GF16.mul(m12, m24) ^ GF16.mul(m14, m22)).toInt8()
    let m13xm24_m14xm23: Int8 = (GF16.mul(m13, m24) ^ GF16.mul(m14, m23)).toInt8()
    let result: Int8 = GF16.mul(//determinant3x3(m, off, 0, 1, 2),            (GF16.mul(m00, m11xm22_m12xm21) ^                GF16.mul(m01, m10xm22_m12xm20) ^                GF16.mul(m02, m10xm21_m11xm20)),            (GF16.mul(m33, m44) ^ GF16.mul(m34, m43))).toInt8()
    result ^= GF16.mul(//determinant3x3(m, off, 0, 1, 3),            (GF16.mul(m00, m11xm23_m13xm21) ^                GF16.mul(m01, m10xm23_m13xm20) ^                GF16.mul(m03, m10xm21_m11xm20)),            (GF16.mul(m32, m44) ^ GF16.mul(m34, m42)))
    result ^= GF16.mul(//determinant3x3(m, off, 0, 1, 4),            (GF16.mul(m00, m11xm24_m14xm21) ^                GF16.mul(m01, m10xm24_m14xm20) ^                GF16.mul(m04, m10xm21_m11xm20)),            (GF16.mul(m32, m43) ^ GF16.mul(m33, m42)))
    result ^= GF16.mul(//determinant3x3(m, off, 0, 2, 3),            (GF16.mul(m00, m12xm23_m13xm22) ^                GF16.mul(m02, m10xm23_m13xm20) ^                GF16.mul(m03, m10xm22_m12xm20)),            (GF16.mul(m31, m44) ^ GF16.mul(m34, m41)))
    result ^= GF16.mul(//determinant3x3(m, off, 0, 2, 4),            (GF16.mul(m00, m12xm24_m14xm22) ^                GF16.mul(m02, m10xm24_m14xm20) ^                GF16.mul(m04, m10xm22_m12xm20)),            (GF16.mul(m31, m43) ^ GF16.mul(m33, m41)))
    result ^= GF16.mul(//determinant3x3(m, off, 0, 3, 4),            (GF16.mul(m00, m13xm24_m14xm23) ^                GF16.mul(m03, m10xm24_m14xm20) ^                GF16.mul(m04, m10xm23_m13xm20)),            (GF16.mul(m31, m42) ^ GF16.mul(m32, m41)))
    result ^= GF16.mul(//determinant3x3(m, off, 1, 2, 3),            (GF16.mul(m01, m12xm23_m13xm22) ^                GF16.mul(m02, m11xm23_m13xm21) ^                GF16.mul(m03, m11xm22_m12xm21)),            (GF16.mul(m30, m44) ^ GF16.mul(m34, m40)))
    result ^= GF16.mul(//determinant3x3(m, off, 1, 2, 4),            (GF16.mul(m01, m12xm24_m14xm22) ^                GF16.mul(m02, m11xm24_m14xm21) ^                GF16.mul(m04, m11xm22_m12xm21)),            (GF16.mul(m30, m43) ^ GF16.mul(m33, m40)))
    result ^= GF16.mul(//determinant3x3(m, off, 1, 3, 4),            (GF16.mul(m01, m13xm24_m14xm23) ^                GF16.mul(m03, m11xm24_m14xm21) ^                GF16.mul(m04, m11xm23_m13xm21)),            (GF16.mul(m30, m42) ^ GF16.mul(m32, m40)))
    result ^= GF16.mul(//determinant3x3(m, off, 2, 3, 4),            (GF16.mul(m02, m13xm24_m14xm23) ^                GF16.mul(m03, m12xm24_m14xm22) ^                GF16.mul(m04, m12xm23_m13xm22)),            (GF16.mul(m30, m41) ^ GF16.mul(m31, m40)))
    return result
    }

    public func generateASMatrixTo(target: Array<Int8>, off: Int64, a: Int8) {
    for (i in 0..l) {
        for (j in 0..l) {
            let coefficient: Int8 = (8 - (i + j)).toInt8()
            if (l == 5 && i == 4 && j == 4) {
                coefficient = 9
            }
            target[ixl + j] ^= GF16.mul(coefficient, a)
        }
    }
    }

    public func genAFqS(c: Array<Int8>, cOff: Int64, ptMatrix: Array<Int8>, off: Int64) {
    // Initialize with be_aI
    th be_aI        be_aI(ptMatrix, off, c[cOff])
    // Process middle terms
    dle terms        for (int i = 1; i < l - 1; ++i)        {
            gf16mScaleTo(S[i], c[cOff + i], ptMatrix, off);
        }
    // Handle last term with special case
    (if(cial case        byte lastScalar = (byte)((c[cOff + l - 1] != 0)) { c[cOff + l - 1] } else { (if(16 - (c[cOff] + (c[cOff] == 0) { 1 } else { 0))) }) })
    gf16mScaleTo(S[l - 1], lastScalar, ptMatrix, off)
    }

    public func gf16mScaleTo(a: Array<Int8>, k: Int8, c: Array<Int8>, cOff: Int64) {
    for (i in 0..l) {
        for (j in 0..l) {
            c[il + j + cOff] ^= GF16.mul(a[il + j], k)
        }
    }
    }

    public func genF(map2: MapGroup2, map1: MapGroup1, T12: Array<Array<Array<Int8>>>) {
    // Copy initial matrices
    matrices        copy4DMatrix(map1.p11, map2.f11, m, v, v, lsq)
    copy4DMatrix(map1.p12, map2.f12, m, v, o, lsq)
    copy4DMatrix(map1.p21, map2.f21, m, o, v, lsq)
    for (i in 0..m) {
        for (j in 0..v) {
            for (k in 0..o) {
                for (index in 0..v) {
                    GF16Utils.gf16mMulToTo(map1.p11[i][j][index], T12[index][k], map1.p11[i][index][j], map2.f12[i][j][k], map2.f21[i][k][j], l)
                }
            }
        }
    }
    }

    static public func copy4DMatrix(src: Array<Array<Array<Array<Int8>>>>, dest: Array<Array<Array<Array<Int8>>>>, dim1: Int64, dim2: Int64, dim3: Int64, lsq: Int64) {
    for (i in 0..dim1) {
        for (j in 0..dim2) {
            for (k in 0..dim3) {
                Array::copyOf(src[i][j][k],  lsq)
            }
        }
    }
    }

    public func genP22(outP22: Array<Int8>, outOff: Int64, T12: Array<Array<Array<Int8>>>, P21: Array<Array<Array<Array<Int8>>>>, F12: Array<Array<Array<Array<Int8>>>>) {
    // Initialize P22 with zeros
    th zeros        int oxlsq = o * lsq
    let oxoxlsq: Int64 = oxlsq * o
    let P22: Array<Int8> = Array<Int8>(m * oxoxlsq)
    for (i in 0..m) {
        for (j in 0..o) {
            for (k in 0..o) {
                for (index in 0..v) {
                    //  P22[i][j][k] ^= (T12[index][j] * F12[i][index][k]) ^ (P21[i][j][index] * T12[index][k])
                    GF16Utils.gf16mMulTo(T12[index][j], F12[i][index][k], P21[i][j][index], T12[index][k], P22, kxlsq, l)
                }
            }
        }
    }
    // Convert GF16 elements to packed bytes
    ked bytes        GF16.encode(P22, outP22, outOff, P22.size)
    }

    public func genSeedsAndT12(T12: Array<Array<Array<Int8>>>, skSeed: Array<Int8>) {
    let gf16sPrngPrivate: Int64 = v * o * l
    let bytesPrngPrivate: Int64 = (gf16sPrngPrivate + 1) >>> 1
    let prngOutput: Array<Int8> = Array<Int8>(bytesPrngPrivate)
    // Generate PRNG output using SHAKE-256
    SHAKE-256        SHAKEDigest shake = new SHAKEDigest(256)
    shake.update(skSeed, 0, skSeed.size)
    shake.doFinal(prngOutput, 0, prngOutput.size)
    // Convert bytes to GF16 array
    F16 array        byte[] gf16PrngOutput = new byte[gf16sPrngPrivate]
    GF16.decode(prngOutput, gf16PrngOutput, gf16sPrngPrivate)
    // Generate T12 matrices
    matrices        int ptArray = 0
    for (j in 0..v) {
        for (k in 0..o) {
            //gen_a_FqS_ct
            genAFqSCT(gf16PrngOutput, ptArray, T12[j][k])
            ptArray += l
        }
    }
    }

    public func genABQP(map1: MapGroup1, pkSeed: Array<Int8>) {
    let gf16sPrngPublic: Int64 = lsq * (2 * m * alpha + m * (n * n - m * m)) + l * 2 * m * alpha
    let qTemp: Array<Int8> = Array<Int8>((m * alpha * l) << 1)
    let prngOutput: Array<Int8> = Array<Int8>((gf16sPrngPublic + 1) >> 1)
    if (params.isPkExpandShake())        {
            final int SHAKE128_RATE = 168; // 1344-bit rate = 168 bytes
            long blockCounter = 0;
            int offset = 0;
            int remaining = prngOutput.size;
            byte[] counterBytes = new byte[8];
            SHAKEDigest shake = new SHAKEDigest(128);
            while (remaining > 0)
            {
                // Process seed + counter
                shake.update(pkSeed, 0, pkSeed.size);
                Pack.longToLittleEndian(blockCounter, counterBytes, 0);
                shake.update(counterBytes, 0, 8);

                // Calculate bytes to generate in this iteration
                int bytesToGenerate = min(remaining, SHAKE128_RATE);

                // Generate output (XOF mode)
                shake.doFinal(prngOutput, offset, bytesToGenerate) {
        ;

                offset += bytesToGenerate;
                remaining -= bytesToGenerate;
                blockCounter++;
            }
    }
    else        {
            // Create a 16-byte IV (all zeros)
            byte[] iv = new byte[16]; // automatically zero-initialized
            // AES-CTR-based expansion
            // Set up AES engine in CTR (SIC) mode.
            // SICBlockCipher implements CTR mode for AES.
            CTRModeCipher ctrCipher = SICBlockCipher.newInstance(AESEngine.newInstance());
            ctrCipher.init(true, new ParametersWithIV(new KeyParameter(pkSeed), iv));
            int blockSize = ctrCipher.getBlockSize(); // typically 16 bytes
            byte[] zeroBlock = new byte[blockSize];     // block of zeros

            int offset = 0;
            // Process full blocks
            while (offset + blockSize <= prngOutput.size)
            {
                ctrCipher.processBlock(zeroBlock, 0, prngOutput, offset);
                offset += blockSize;
            }
            // Process any remaining partial block.
            if (offset < prngOutput.size)
            {
                ctrCipher.processBlock(zeroBlock, 0, zeroBlock, 0);
                int remaining = prngOutput.size - offset;
                Array::copyOf(zeroBlock,  remaining);
            }
        }
    if ((lsq & 1) == 0)        {
            map1.decode(prngOutput, (gf16sPrngPublic - qTemp.size) >> 1, l >= 4) {
    }
    else        {
            byte[] temp = new byte[gf16sPrngPublic - qTemp.size];
            GF16.decode(prngOutput, temp, temp.size);
            map1.fill(temp, l >= 4);
        }
    if (l >= 4)        {
            GF16.decode(prngOutput, (gf16sPrngPublic - qTemp.size) >> 1, qTemp, 0, qTemp.size);
            int ptArray = 0;
            // Post-processing for invertible matrices
            int offset = m * alpha * l;
            for (int pi = 0; pi < m; ++pi)
            {
                for (int a = 0; a < alpha; ++a)
                {
                    makeInvertibleByAddingAS(map1.aAlpha[pi][a], 0);
                    makeInvertibleByAddingAS(map1.bAlpha[pi][a], 0);
                    genAFqS(qTemp, ptArray, map1.qAlpha1[pi][a], 0);
                    genAFqS(qTemp, offset, map1.qAlpha2[pi][a], 0) {
        ;
                    ptArray += l;
                    offset += l;
                }
            }
    }
    else        {
            int oxalphaxlsq = o * alpha * lsq;
            byte[] fixedAbq = (byte[])fixedAbqSet[o];
            MapGroup1.fillAlpha(fixedAbq, 0, map1.aAlpha, m * oxalphaxlsq);
            MapGroup1.fillAlpha(fixedAbq, oxalphaxlsq, map1.bAlpha, (m - 1) * oxalphaxlsq);
            MapGroup1.fillAlpha(fixedAbq, oxalphaxlsq * 2, map1.qAlpha1, (m - 2) * oxalphaxlsq);
            MapGroup1.fillAlpha(fixedAbq, oxalphaxlsq * 3, map1.qAlpha2, (m - 3) * oxalphaxlsq);
        }
    }

    public func genMap1T12Map2(keyElements: SnovaKeyElements, pkSeed: Array<Int8>, skSeed: Array<Int8>) {
    // Generate T12 matrix
    2 matrix        genSeedsAndT12(keyElements.T12, skSeed)
    // Generate map components
    omponents        genABQP(keyElements.map1, pkSeed)
    // Generate F matrices
    matrices        genF(keyElements.map2, keyElements.map1, keyElements.T12)
    }

}