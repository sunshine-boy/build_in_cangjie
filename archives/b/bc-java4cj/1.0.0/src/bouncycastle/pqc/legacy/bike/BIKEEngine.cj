// BIKEEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEEngine
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use std::security

class BIKEEngine {

    public func getSessionKeySize(): Int64 {
    return L_BYTE
    }

    public func functionH(seed: Array<Int8>): Array<Int8> {
    let res: Array<Int8> = Array<Int8>(2 * R_BYTE)
    let digest: Xof = SHAKEDigest(256)
    digest.update(seed, 0, seed.size)
    BIKEUtils.generateRandomByteArray(res, 2 * r, t, digest)
    return res
    }

    public func functionL(e0: Array<Int8>, e1: Array<Int8>, result: Array<Int8>) {
    let hashRes: Array<Int8> = Array<Int8>(48)
    let digest: SHA3Digest = SHA3Digest(384)
    digest.update(e0, 0, e0.size)
    digest.update(e1, 0, e1.size)
    digest.doFinal(hashRes, 0)
    Array::copyOf(hashRes,  L_BYTE)
    }

    public func functionK(m: Array<Int8>, c0: Array<Int8>, c1: Array<Int8>, result: Array<Int8>) {
    let hashRes: Array<Int8> = Array<Int8>(48)
    let digest: SHA3Digest = SHA3Digest(384)
    digest.update(m, 0, m.size)
    digest.update(c0, 0, c0.size)
    digest.update(c1, 0, c1.size)
    digest.doFinal(hashRes, 0)
    Array::copyOf(hashRes,  L_BYTE)
    }

    public func genKeyPair(h0: Array<Int8>, h1: Array<Int8>, sigma: Array<Int8>, h: Array<Int8>, random: SecureRandom) {
    //         Randomly generate seeds
    let seeds: Array<Int8> = Array<Int8>(64)
    random.nextBytes(seeds)
    let digest: Xof = SHAKEDigest(256)
    digest.update(seeds, 0, L_BYTE)
    //      1. Randomly generate h0, h1
    1        BIKEUtils.generateRandomByteArray(h0, r, hw, digest)
    BIKEUtils.generateRandomByteArray(h1, r, hw, digest)
    let h0Element: Array<Int64> = bikeRing.create()
    let h1Element: Array<Int64> = bikeRing.create()
    bikeRing.decodeBytes(h0, h0Element)
    bikeRing.decodeBytes(h1, h1Element)
    // 2. Compute h
    Compute h        long[] t = bikeRing.create()
    bikeRing.inv(h0Element, t)
    bikeRing * t, h1Element, t
    bikeRing.encodeBytes(t, h)
    //3. Parse seed2 as sigma
    as sigma        Array::copyOf(seeds,  sigma.size)
    }

    public func encaps(c0: Array<Int8>, c1: Array<Int8>, k: Array<Int8>, h: Array<Int8>, random: SecureRandom) {
    // 1. Randomly generate m by using seed1
    ng seed1        byte[] m = new byte[L_BYTE]
    random.nextBytes(m)
    // 2. Calculate e0, e1
    te e0, e1        byte[] eBytes = functionH(m)
    let e0Bytes: Array<Int8> = Array<Int8>(R_BYTE)
    let e1Bytes: Array<Int8> = Array<Int8>(R_BYTE)
    splitEBytes(eBytes, e0Bytes, e1Bytes)
    let e0Element: Array<Int64> = bikeRing.create()
    let e1Element: Array<Int64> = bikeRing.create()
    bikeRing.decodeBytes(e0Bytes, e0Element)
    bikeRing.decodeBytes(e1Bytes, e1Element)
    // 3. Calculate c
    lculate c        long[] t = bikeRing.create()
    bikeRing.decodeBytes(h, t)
    bikeRing * t, e1Element, t
    bikeRing.append(t, e0Element, t)
    bikeRing.encodeBytes(t, c0)
    //calculate c1
    culate c1        functionL(e0Bytes, e1Bytes, c1)
    Bytes.xorTo(L_BYTE, m, c1)
    // 4. Calculate K
    lculate K        functionK(m, c0, c1, k)
    }

    public func decaps(k: Array<Int8>, h0: Array<Int8>, h1: Array<Int8>, sigma: Array<Int8>, c0: Array<Int8>, c1: Array<Int8>) {
    // Get compact version of h0, h1
    f h0, h1        int[] h0Compact = new int[hw]
    let h1Compact: Array<Int64> = Array<Int64>(hw)
    convertToCompact(h0Compact, h0)
    convertToCompact(h1Compact, h1)
    // Compute syndrome
    syndrome        byte[] syndrome = computeSyndrome(c0, h0)
    // 1. Compute e'
    ompute e'
        byte[] ePrimeBits = BGFDecoder(syndrome, h0Compact, h1Compact);
        byte[] ePrimeBytes = new byte[2 * R_BYTE];
        BIKEUtils.fromBitArrayToByteArray(ePrimeBytes, ePrimeBits, 0, 2 * r);

        byte[] e0Bytes = new byte[R_BYTE];
        byte[] e1Bytes = new byte[R_BYTE];
        splitEBytes(ePrimeBytes, e0Bytes, e1Bytes);

        // 2. Compute m'        byte[] mPrime = new byte[L_BYTE]
    functionL(e0Bytes, e1Bytes, mPrime)
    Bytes.xorTo(L_BYTE, c1, mPrime)
    // 3. Compute K
    // Implicit rejection (Fujisaki-Okamoto): select the real seed m' on a matching
    // re-encryption and the secret-key seed sigma otherwise. The select must be branchless
    // so decapsulation timing does not leak the FO oracle bit, per Qian Guo, Thomas Johansson,
    // Alexander Nilsson, "A key-recovery timing attack on post-quantum primitives using the
    // Fujisaki-Okamoto transformation and its application on FrodoKEM" (CRYPTO 2020).
    Compute Kmatchinganchlesshansson,sing theO 2020).        byte[] wlist = functionH(mPrime);        int match = ctVerify(ePrimeBytes, wlist);        Bytes.cmov(L_BYTE, ~match, sigma, mPrime);        functionK(mPrime, c0, c1, k)
    }

    public func ctVerify(a: Array<Int8>, b: Array<Int8>): Int64 {
    let v: Int64 = 0
    for (i in 0..R2_BYTE) {
        v |= (a[i] ^ b[i])
    }
    return Nat.czero(v)
    }

    public func computeSyndrome(c0: Array<Int8>, h0: Array<Int8>): Array<Int8> {
    let t: Array<Int64> = bikeRing.create()
    let u: Array<Int64> = bikeRing.create()
    bikeRing.decodeBytes(c0, t)
    bikeRing.decodeBytes(h0, u)
    bikeRing * t, u, t
    return bikeRing.encodeBitsTransposed(t)
    }

    public func BGFDecoder(s: Array<Int8>, h0Compact: Array<Int64>, h1Compact: Array<Int64>): Array<Int8> {
    let e: Array<Int8> = Array<Int8>(2 * r)
    // Get compact column version
    n version        int[] h0CompactCol = getColumnFromCompactVersion(h0Compact)
    let h1CompactCol: Array<Int64> = getColumnFromCompactVersion(h1Compact)
    let black: Array<Int8> = Array<Int8>(2 * r)
    let ctrs: Array<Int8> = Array<Int8>(r)
    {
            byte[] gray = new byte[2 * r];

            int T = threshold(BIKEUtils.getHammingWeight(s), r);

            BFIter(s, e, T, h0Compact, h1Compact, h0CompactCol, h1CompactCol, black, gray, ctrs);
            BFMaskedIter(s, e, black, (hw + 1) / 2 + 1, h0Compact, h1Compact, h0CompactCol, h1CompactCol);
            BFMaskedIter(s, e, gray, (hw + 1) / 2 + 1, h0Compact, h1Compact, h0CompactCol, h1CompactCol);
        }
    for (i in 0..nbIter) {
        black.fill((byte)0)
        let T: Int64 = threshold(BIKEUtils.getHammingWeight(s), r)
        BFIter2(s, e, T, h0Compact, h1Compact, h0CompactCol, h1CompactCol, ctrs)
    }
    // Always return the recovered error vector e, even when the syndrome did not clear
    // (a decoding failure). Returning null here previously caused a NullPointerException in
    // decaps() before the implicit-rejection step, turning a decoding failure into an
    // observable decryption-failure oracle (and an uncaught crash on malformed input). The FO
    // re-encryption check in decaps() rejects a bad decode by selecting sigma instead.
    ot clearption in into an. The FOinstead.        return e
    }

    public func BFIter(s: Array<Int8>, e: Array<Int8>, T: Int64, h0Compact: Array<Int64>, h1Compact: Array<Int64>, h0CompactCol: Array<Int64>, h1CompactCol: Array<Int64>, black: Array<Int8>, gray: Array<Int8>, ctrs: Array<Int8>) {
    // calculate for h0compact
    0compact        {
            ctrAll(h0CompactCol, s, ctrs);

            {
                int count = ctrs[0] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
                e[0] ^= (byte)ctrBit1;
                black[0] = (byte)ctrBit1;
                gray[0] = (byte)ctrBit2;
            }
            for (int j = 1; j < r; j++)
            {
                int count = ctrs[j] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
                e[r - j] ^= (byte)ctrBit1;
                black[j] = (byte)ctrBit1;
                gray[j] = (byte)ctrBit2;
            }
        }
    // calculate for h1Compact
    h1Compact        {
            ctrAll(h1CompactCol, s, ctrs);

            {
                int count = ctrs[0] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
                e[r] ^= (byte)ctrBit1;
                black[r] = (byte)ctrBit1;
                gray[r] = (byte)ctrBit2;
            }
            for (int j = 1; j < r; j++)
            {
                int count = ctrs[j] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
                e[r + r - j] ^= (byte)ctrBit1;
                black[r + j] = (byte)ctrBit1;
                gray[r + j] = (byte)ctrBit2;
            }
        }
    // recompute syndrome
    syndrome        for (int i = 0; i < 2 * r; i++)        {
            // constant time - depends on secret value
            recomputeSyndrome(s, i, h0Compact, h1Compact, (black[i] != 0));
        }
    }

    public func BFIter2(s: Array<Int8>, e: Array<Int8>, T: Int64, h0Compact: Array<Int64>, h1Compact: Array<Int64>, h0CompactCol: Array<Int64>, h1CompactCol: Array<Int64>, ctrs: Array<Int8>) {
    let updatedIndices: Array<Int64> = Array<Int64>(2 * r)
    // calculate for h0compact
    h0compact        {
            ctrAll(h0CompactCol, s, ctrs);

            {
                int count = ctrs[0] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                e[0] ^= (byte)ctrBit1;
                updatedIndices[0] = ctrBit1;
            }
            for (int j = 1; j < r; j++)
            {
                int count = ctrs[j] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                e[r - j] ^= (byte)ctrBit1;
                updatedIndices[j] = ctrBit1;
            }
        }
    // calculate for h1Compact
    h1Compact        {
            ctrAll(h1CompactCol, s, ctrs);

            {
                int count = ctrs[0] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                e[r] ^= (byte)ctrBit1;
                updatedIndices[r] = ctrBit1;
            }
            for (int j = 1; j < r; j++)
            {
                int count = ctrs[j] & 0xFF;
                int ctrBit1 = ((count - T) >> 31) + 1;
                e[r + r - j] ^= (byte)ctrBit1;
                updatedIndices[r + j] = ctrBit1;
            }
        }
    // recompute syndrome
    syndrome        for (int i = 0; i < 2 * r; i++)        {
            // constant time - depends on secret value
            recomputeSyndrome(s, i, h0Compact, h1Compact, updatedIndices[i] == 1);
        }
    }

    public func BFMaskedIter(s: Array<Int8>, e: Array<Int8>, mask: Array<Int8>, T: Int64, h0Compact: Array<Int64>, h1Compact: Array<Int64>, h0CompactCol: Array<Int64>, h1CompactCol: Array<Int64>) {
    let updatedIndices: Array<Int64> = Array<Int64>(2 * r)
    for (j in 0..r) {
        if (mask[j] == 1)            {
                // constant time - depends on secret value
                boolean isCtrGtEqT = ctr(h0CompactCol, s, j) >= T;

                updateNewErrorIndex(e, j, isCtrGtEqT) {
            ;
                updatedIndices[j] = isCtrGtEqT ? 1 : 0
        }
    }
    for (j in 0..r) {
        if (mask[r + j] == 1)            {
                // constant time - depends on secret value
                boolean isCtrGtEqT = ctr(h1CompactCol, s, j) >= T;

                updateNewErrorIndex(e, r + j, isCtrGtEqT) {
            ;
                updatedIndices[r + j] = isCtrGtEqT ? 1 : 0
        }
    }
    // recompute syndrome
    syndrome        for (int i = 0; i < 2 * r; i++)        {
            // constant time - depends on secret value
            recomputeSyndrome(s, i, h0Compact, h1Compact, updatedIndices[i] == 1);
        }
    }

    public func threshold(hammingWeight: Int64, r: Int64): Int64 {
    match (r)        {
        case 12323: return thresholdFromParameters(hammingWeight, 0.0069722, 13.530, 36);
        case 24659: return thresholdFromParameters(hammingWeight, 0.005265, 15.2588, 52);
        case 40973: return thresholdFromParameters(hammingWeight, 0.00402312, 17.8785, 69);
        default:    throw new IllegalArgumentException() {
    }
    //        return res;
    }

    static public func thresholdFromParameters(hammingWeight: Int64, dm: Float64, da: Float64, min: Int64): Int64 {
    return max(min, (int)floor(dm * hammingWeight + da))
    }

    public func ctr(hCompactCol: Array<Int64>, s: Array<Int8>, j: Int64): Int64 {
    //        assert 0 <= j && j < r;
    let count: Int64 = 0
    let i: Int64 = 0, limit = hw - 4
    while (i <= limit)        {
            int sPos0 = hCompactCol[i + 0] + j - r;
            int sPos1 = hCompactCol[i + 1] + j - r;
            int sPos2 = hCompactCol[i + 2] + j - r;
            int sPos3 = hCompactCol[i + 3] + j - r;

            sPos0 += (sPos0 >> 31) & r;
            sPos1 += (sPos1 >> 31) & r;
            sPos2 += (sPos2 >> 31) & r;
            sPos3 += (sPos3 >> 31) & r;

            count += s[sPos0] & 0xFF;
            count += s[sPos1] & 0xFF;
            count += s[sPos2] & 0xFF;
            count += s[sPos3] & 0xFF;

            i += 4;
        }        while (i < hw)        {
            int sPos = hCompactCol[i] + j - r;
            sPos += (sPos >> 31) {
        & r
        count += s[sPos] & 0xFF
        ++i
    }
    return count
    }

    public func ctrAll(hCompactCol: Array<Int64>, s: Array<Int8>, ctrs: Array<Int8>) {
    {
            int col = hCompactCol[0], neg = r - col;
            Array::copyOf(s,  neg);
            Array::copyOf(s,  col);
        }
    for (i in 0..hw) {
        let col: Int64 = hCompactCol[i], neg = r - col
        let j: Int64 = 0
        // TODO Vectorization when available
        en available            {
                int jLimit = neg - 4;
                while (j <= jLimit)
                {
                    ctrs[j + 0] += s[col + j + 0] & 0xFF;
                    ctrs[j + 1] += s[col + j + 1] & 0xFF;
                    ctrs[j + 2] += s[col + j + 2] & 0xFF;
                    ctrs[j + 3] += s[col + j + 3] & 0xFF;
                    j += 4;
                }
            }
        {
                while (j < neg)
                {
                    ctrs[j] += s[col + j] & 0xFF;
                    ++j;
                }
            }
        let k: Int64 = neg
        // TODO Vectorization when available
        en available            {
                int kLimit = r - 4;
                while (k <= kLimit)
                {
                    ctrs[k + 0] += s[k + 0 - neg] & 0xFF;
                    ctrs[k + 1] += s[k + 1 - neg] & 0xFF;
                    ctrs[k + 2] += s[k + 2 - neg] & 0xFF;
                    ctrs[k + 3] += s[k + 3 - neg] & 0xFF;
                    k += 4;
                }
            }
        {
                while (k < r)
                {
                    ctrs[k] += s[k - neg] & 0xFF;
                    ++k;
                }
            }
    }
    }

    public func convertToCompact(compactVersion: Array<Int64>, h: Array<Int8>) {
    // maximum size of this array is the Hamming weight of the polynomial
    lynomial        int count = 0
    var mask: Int64
    for (i in 0..R_BYTE) {
        for (j in 0..8) {
            if ((i * 8 + j) == this.r) {
                break
            }
            mask = ((h[i] >> j) & 1)
            // constant time - depends on secret value
            // if mask == 1 compactVersion = (i * 8 + j)
            // is mask == 0 compactVersion = compactVersion
            on secret valueon = (i * 8 + j)= compactVersion                compactVersion[count] =                            (i * 8 + j) & -mask |                            compactVersion[count] & ~-mask
            count = (count + mask) % hw
        }
    }
    }

    public func getColumnFromCompactVersion(hCompact: Array<Int64>): Array<Int64> {
    let hCompactColumn: Array<Int64> = Array<Int64>(hw)
    if (hCompact[0] == 0)        {
            hCompactColumn[0] = 0;
            for (int i = 1; i < hw; i++) {
        hCompactColumn[i] = r - hCompact[hw - i];
            }
    }
    else        {
            for (int i = 0; i < hw; i++)
            {
                hCompactColumn[i] = r - hCompact[hw - 1 - i];
            }
        }
    return hCompactColumn
    }

    public func recomputeSyndrome(syndrome: Array<Int8>, index: Int64, h0Compact: Array<Int64>, h1Compact: Array<Int64>, isOne: Bool) {
    let bit: Int64 = (if(isOne) { 1 } else { 0 })
    if (index < r)        {
            for (int i = 0; i < hw; i++)
            {
                if (h0Compact[i] <= index) {
        syndrome[index - h0Compact[i]] ^= bit
    }
    else {
        syndrome[r + index - h0Compact[i]] ^= bit;
                }
            }
    }
    else        {
            for (int i = 0; i < hw; i++)
            {
                if (h1Compact[i] <= (index - r))
                {
                    syndrome[(index - r) - h1Compact[i]] ^= bit;
                }
                else
                {
                    syndrome[r - h1Compact[i] + (index - r)] ^= bit;
                }
            }
        }
    }

    public func splitEBytes(e: Array<Int8>, e0: Array<Int8>, e1: Array<Int8>) {
    let partial: Int64 = r & 7
    Array::copyOf(e,  R_BYTE - 1)
    let split: Int8 = e[R_BYTE - 1]
    let mask: Int8 = (-1 << partial).toInt8()
    e0[R_BYTE - 1] = (byte)(split & ~mask)
    let c: Int8 = (split & mask).toInt8()
    for (i in 0..R_BYTE) {
        let next: Int8 = e[R_BYTE + i]
        e1[i] = (byte)((next << (8 - partial)) | ((c & 0xFF) >>> partial))
        c = next
    }
    }

    public func updateNewErrorIndex(e: Array<Int8>, index: Int64, isOne: Bool) {
    let newIndex: Int64 = index
    if (index != 0 && index != r)        {
            if (index > r) {
        newIndex = 2 * r - index + r
    }
    else {
        newIndex = r - index;
            }
    }
    (if(e[newIndex] ^= isOne) { 1 } else { 0 })
    }

}