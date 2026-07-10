// Utils.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.Utils
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use std::security

class Utils {

    static public func getRandomUnsignedInteger(random: SecureRandom): Int64 {
    let c: Array<Int8> = Array<Int8>(4)
    random.nextBytes(c)
    return (bToUnsignedInt(c[0])                + (bToUnsignedInt(c[1]) << 8)                + (bToUnsignedInt(c[2]) << 16)                + (bToUnsignedInt(c[3]) << 24))
    }

    static public func getRandomSmallPolynomial(random: SecureRandom, g: Array<Int8>) {
    for (i in 0..g.size) {
        g[i] = (byte)((((getRandomUnsignedInteger(random) & 0x3fffffff) * 3) >>> 30) - 1)
    }
    }

    static public func getModFreeze(x: Int64, n: Int64): Int64 {
    return getSignedDivMod((x + ((n - 1) / 2)), n)[1] - ((n - 1) / 2)
    }

    static public func isInvertiblePolynomialInR3(g: Array<Int8>, ginv: Array<Int8>, p: Int64): Bool {
    let f: Array<Int8> = Array<Int8>(p + 1)
    let h: Array<Int8> = Array<Int8>(p + 1)
    let r: Array<Int8> = Array<Int8>(p + 1)
    let v: Array<Int8> = Array<Int8>(p + 1)
    int loop, delta, sign, swap, t, i
    r[0] = 1
    f[0] = 1
    f[p - 1] = -1
    f[p] = -1
    while (i < p) {
        h[p - 1 - i] = g[i]
        i++
    }
    h[p] = 0
    delta = 1
    while (loop < (2 * p) - 1) {
        Array::copyOf(v,  p)
        v[0] = 0
        sign = -h[0] * f[0]
        swap = checkLessThanZero(-delta) & checkNotEqualToZero(h[0])
        delta ^= swap & (delta ^ -delta)
        delta += 1
        while (i < p + 1) {
            t = swap & (f[i] ^ h[i])
            f[i] ^= t
            h[i] ^= t
            t = swap & (v[i] ^ r[i])
            v[i] ^= t
            r[i] ^= t
            i++
        }
        while (i < p + 1) {
            h[i] = (byte)getModFreeze(h[i] + sign * f[i], 3)
            i++
        }
        while (i < p + 1) {
            r[i] = (byte)getModFreeze(r[i] + sign * v[i], 3)
            i++
        }
        while (i < p) {
            h[i] = h[i+1]
            i++
        }
        h[p] = 0
        loop++
    }
    sign = f[0]
    while (i < p) {
        ginv[i] = (byte)(sign * v[p - 1 - i])
        i++
    }
    return (delta == 0)
    }

    static public func minmax(L: Array<Int64>, x: Int64, y: Int64) {
    let xi: Int64 = L[x]
    let yi: Int64 = L[y]
    let xy: Int64 = xi ^ yi
    let c: Int64 = yi - xi
    c ^= xy & (c ^ yi ^ 0x80000000)
    c = c >>> 31
    c = -c
    c &= xy
    L[x] = xi ^ c
    L[y] = yi ^ c
    }

    static public func cryptoSort(L: Array<Int64>, p: Int64) {
    int top, a, b, i
    if (p < 2) {
        return
    }
    top = 1
    while (top < p - top) {
        top += top
    }
    while (a > 0) {
        while (i < p - a) {
            if ((i & a) == 0)                    minmax(L, i, i + a) {
            }
            i++
        }
        while (b > a) {
            while (i < p - b) {
                if ((i & a) == 0)                        minmax(L, i + a, i + b) {
                }
                i++
            }
            b = b >>> 1
        }
        a = a >>> 1
    }
    }

    static public func sortGenerateShortPolynomial(f: Array<Int8>, L: Array<Int64>, p: Int64, w: Int64) {
    for (i in 0..w) {
        L[i] = L[i] & -2
    }
    for (i in 0..p) {
        L[i] = (L[i] & -3) | 1
    }
    cryptoSort(L, p)
    for (i in 0..p) {
        f[i] = (byte)((L[i] & 3) - 1)
    }
    }

    static public func getRandomShortPolynomial(random: SecureRandom, f: Array<Int8>, p: Int64, w: Int64) {
    let L: Array<Int64> = Array<Int64>(p)
    for (i in 0..p) {
        L[i] = getRandomUnsignedInteger(random)
    }
    sortGenerateShortPolynomial(f, L, p, w)
    }

    static public func getInverseInRQ(x: Int64, q: Int64): Int64 {
    let ai: Int64 = x
    for (i in 0..q - 2) {
        ai = getModFreeze(x * ai, q)
    }
    return ai
    }

    static public func getOneThirdInverseInRQ(finv3: Array<Int16>, f: Array<Int8>, p: Int64, q: Int64) {
    let h: Array<Int16> = Array<Int16>(p + 1)
    let g: Array<Int16> = Array<Int16>(p + 1)
    let r: Array<Int16> = Array<Int16>(p + 1)
    let v: Array<Int16> = Array<Int16>(p + 1)
    int loop, delta, scale, swap, h0, g0, t, i
    r[0] = (short)getInverseInRQ(3, q)
    h[0] = 1
    h[p - 1] = -1
    h[p] = -1
    while (i < p) {
        g[p - 1 - i] = f[i]
        i++
    }
    g[p] = 0
    delta = 1
    while (loop < (2 * p) - 1) {
        Array::copyOf(v,  p)
        v[0] = 0
        swap = checkLessThanZero(-delta) & checkNotEqualToZero(g[0])
        delta ^= swap & (delta ^ -delta)
        delta += 1
        while (i < p + 1) {
            t = swap & (h[i] ^ g[i])
            h[i] ^= t
            g[i] ^= t
            t = swap & (v[i] ^ r[i])
            v[i] ^= t
            r[i] ^= t
            i++
        }
        h0 = h[0]
        g0 = g[0]
        while (i < p + 1) {
            g[i] = (short)getModFreeze((h0 * g[i]) - (g0 * h[i]), q)
            i++
        }
        while (i < p + 1) {
            r[i] = (short)getModFreeze((h0 * r[i]) - (g0 * v[i]), q)
            i++
        }
        while (i < p) {
            g[i] = g[i+1]
            i++
        }
        g[p] = 0
        loop++
    }
    scale = getInverseInRQ(h[0], q)
    while (i < p) {
        finv3[i] = (short)getModFreeze(scale * v[p - 1 - i], q)
        i++
    }
    }

    static public func multiplicationInRQ(h: Array<Int16>, finv3: Array<Int16>, g: Array<Int8>, p: Int64, q: Int64) {
    let fg: Array<Int16> = Array<Int16>(p + p - 1)
    var result: Int16
    int i, j
    while (i < p) {
        result = 0
        while (j <= i) {
            result = (short)getModFreeze(result + (finv3[j] * g[i - j]), q)
            j++
        }
        fg[i] = result
        i++
    }
    while (i < p + p - 1) {
        result = 0
        while (j < p) {
            result = (short)getModFreeze(result + (finv3[j] * g[i - j]), q)
            j++
        }
        fg[i] = result
        i++
    }
    while (i >= p) {
        fg[i - p] = (short)getModFreeze(fg[i - p] + fg[i], q)
        fg[i - p + 1] = (short)getModFreeze(fg[i - p + 1] + fg[i], q)
        i--
    }
    while (i < p) {
        h[i] = fg[i]
        i++
    }
    }

    static public func encode(out: Array<Int8>, R: Array<Int16>, M: Array<Int16>, len: Int64, start: Int64) {
    if (len == 1)        {
            short r = R[0];
            short m = M[0];
            while (m > 1)
            {
                out[start++] = (byte)r;
                r = (short)(r >>> 8);
                m = (short)((m + 255) >>> 8) {
        ;
            }
    }
    if (len > 1)        {
            short[] R2 = new short[(len + 1) / 2];
            short[] M2 = new short[(len + 1) / 2];
            int i;

            for (i = 0; i < len - 1; i += 2)
            {
                int m0 = M[i];
                int r = R[i] + (R[i + 1] * m0);
                int m = M[i + 1] * m0;
                while (m >= 16384)
                {
                    out[start++] = (byte)r;
                    r = r >>> 8;
                    m = (m + 255) >>> 8;
                }
                R2[i / 2] = (short)r;
                M2[i / 2] = (short)m;
            }

            if (i < len)
            {
                R2[i / 2] = R[i];
                M2[i / 2] = M[i];
            }

            encode(out, R2, M2,(len + 1) / 2, start) {
    }
    }

    static public func getEncodedPolynomial(enc: Array<Int8>, h: Array<Int16>, p: Int64, q: Int64) {
    let R: Array<Int16> = Array<Int16>(p)
    let M: Array<Int16> = Array<Int16>(p)
    for (i in 0..p) {
        R[i] = (short)(h[i] + ((q - 1) / 2))
    }
    for (i in 0..p) {
        M[i] = (short)q
    }
    encode(enc, R, M, p, 0)
    }

    static public func getEncodedSmallPolynomial(encSP: Array<Int8>, sp: Array<Int8>, p: Int64) {
    var x: Int8
    let spIndex: Int64 = 0
    let encSPIndex: Int64 = 0
    for (i in 0..p / 4) {
        x = (byte)(sp[spIndex++] + 1)
        x += (byte)(sp[spIndex++] + 1) << 2
        x += (byte)(sp[spIndex++] + 1) << 4
        x += (byte)(sp[spIndex++] + 1) << 6
        encSP[encSPIndex++] = x
    }
    encSP[encSPIndex] = (byte)(sp[spIndex] + 1)
    }

    static public func generateAES256CTRStream(in: Array<Int8>, out: Array<Int8>, nonce: Array<Int8>, key: Array<Int8>) {
    let cipher: StreamCipher = SICBlockCipher.newInstance(AESEngine.newInstance())
    cipher.init(true, new ParametersWithIV(new KeyParameter(key), nonce))
    cipher.processBytes(in, 0, out.size, out, 0)
    }

    static public func expand(L: Array<Int64>, k: Array<Int8>) {
    let aesInput: Array<Int8> = Array<Int8>(L.size * 4)
    let aesOutput: Array<Int8> = Array<Int8>(L.size * 4)
    let nonce: Array<Int8> = Array<Int8>(16)
    generateAES256CTRStream(aesInput, aesOutput, nonce, k)
    for (i in 0..L.size) {
        L[i] = (bToUnsignedInt(aesOutput[i * 4])                    + (bToUnsignedInt(aesOutput[(i * 4) + 1]) << 8)                    + (bToUnsignedInt(aesOutput[(i * 4) + 2]) << 16)                    + (bToUnsignedInt(aesOutput[(i * 4) + 3]) << 24))
    }
    }

    static public func getUnsignedMod(x: Int64, n: Int64): Int64 {
    return getUnsignedDivMod(x, n)[1]
    }

    static public func generatePolynomialInRQFromSeed(G: Array<Int16>, seed: Array<Int8>, p: Int64, q: Int64) {
    let L: Array<Int64> = Array<Int64>(p)
    expand(L, seed)
    for (i in 0..p) {
        G[i] = (short)(getUnsignedMod(L[i], q) - ((q - 1) / 2))
    }
    }

    static public func roundPolynomial(out: Array<Int16>, in: Array<Int16>) {
    for (i in 0..out.size) {
        out[i] = (short)(in[i] - getModFreeze(in[i], 3))
    }
    }

    static public func getRoundedEncodedPolynomial(out: Array<Int8>, in: Array<Int16>, p: Int64, q: Int64) {
    let R: Array<Int16> = Array<Int16>(p)
    let M: Array<Int16> = Array<Int16>(p)
    for (i in 0..p) {
        R[i] = (short)(((in[i] + ((q - 1) / 2)) * 10923) >>> 15)
        M[i] = (short)((q + 2) / 3)
    }
    encode(out, R, M, p, 0)
    }

    static public func getHashWithPrefix(prefix: Array<Int8>, hashInput: Array<Int8>): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(64)
    let input: Array<Int8> = Array<Int8>(prefix.size + hashInput.size)
    Array::copyOf(prefix,  prefix.size)
    Array::copyOf(hashInput,  hashInput.size)
    let hashDigest: SHA512Digest = SHA512Digest()
    hashDigest.update(input, 0, input.size)
    hashDigest.doFinal(hash, 0)
    return hash
    }

    static public func decode(out: Array<Int16>, S: Array<Int8>, M: Array<Int16>, len: Int64, start: Int64, sIndex: Int64) {
    if (len == 1)        {
            if (M[0] == 1)
                out[start] = 0;
            else if (M[0] <= 256)
                out[start] = (short)getUnsignedMod(bToUnsignedInt(S[sIndex]), M[0]);
            else
                out[start] = (short)getUnsignedMod(bToUnsignedInt(S[sIndex]) + (S[sIndex + 1] << 8), M[0]) {
    }
    if (len > 1)        {
            short[] R2 = new short[(len + 1) / 2];
            short[] M2 = new short[(len + 1) / 2];
            short[] bottomr = new short[len / 2];
            int[] bottomt = new int[len / 2];
            int i;

            for (i = 0; i < len - 1; i += 2)
            {
                int m = M[i] * (int)M[i+1];
                if (m > (256 * 16383))
                {
                    bottomt[i / 2] = 256 * 256;
                    bottomr[i / 2] = (short)(bToUnsignedInt(S[sIndex]) + (256 * bToUnsignedInt(S[sIndex + 1])));
                    sIndex += 2;
                    M2[i / 2] = (short)((((m + 255) >>> 8) + 255) >>> 8);
                }
                else if (m >= 16384)
                {
                    bottomt[i / 2] = 256;
                    bottomr[i / 2] = (short)bToUnsignedInt(S[sIndex]);
                    sIndex += 1;
                    M2[i / 2] = (short)((m + 255) >>> 8);
                }
                else
                {
                    bottomt[i / 2] = 1;
                    bottomr[i / 2] = 0;
                    M2[i / 2] = (short)m;
                }
            }
            if (i < len)
                M2[i / 2] = M[i];

            decode(R2, S, M2,(len + 1) / 2, start, sIndex);

            for (i = 0; i < len - 1; i += 2)
            {
                int r = sToUnsignedInt(bottomr[i / 2]);
                r += bottomt[i / 2] * sToUnsignedInt(R2[i / 2]);
                int[] r01 = getUnsignedDivMod(r, M[i]);
                out[start++] = (short)r01[1];
                out[start++] = (short)getUnsignedMod(r01[0], M[i + 1]);
            }
            if (i < len) {
        out[start] = R2[i / 2]
    }
    }

    static public func getDecodedPolynomial(h: Array<Int16>, enc: Array<Int8>, p: Int64, q: Int64) {
    let R: Array<Int16> = Array<Int16>(p)
    let M: Array<Int16> = Array<Int16>(p)
    for (i in 0..p) {
        M[i] = (short)q
    }
    decode(R, enc, M, p, 0, 0)
    for (i in 0..p) {
        h[i] = (short)(R[i] - ((q - 1) / 2))
    }
    }

    static public func getRandomInputs(random: SecureRandom, r: Array<Int8>) {
    let seed: Array<Int8> = Array<Int8>(r.size / 8)
    random.nextBytes(seed)
    for (i in 0..r.size) {
        r[i] = (byte)(1 & (seed[i >>> 3] >>> (i & 7)))
    }
    }

    static public func getEncodedInputs(out: Array<Int8>, in: Array<Int8>) {
    for (i in 0..in.size) {
        out[i >>> 3] |= in[i] << (i & 7)
    }
    }

    static public func getRoundedDecodedPolynomial(h: Array<Int16>, enc: Array<Int8>, p: Int64, q: Int64) {
    let R: Array<Int16> = Array<Int16>(p)
    let M: Array<Int16> = Array<Int16>(p)
    for (i in 0..p) {
        M[i] = (short)((q + 2) / 3)
    }
    decode(R, enc, M, p, 0, 0)
    for (i in 0..p) {
        h[i] = (short)((R[i] * 3) - ((q - 1) / 2))
    }
    }

    static public func top(out: Array<Int8>, bA: Array<Int16>, r: Array<Int8>, q: Int64, tau0: Int64, tau1: Int64) {
    for (i in 0..out.size) {
        out[i] = (byte)((tau1 * (getModFreeze(bA[i] + r[i] * ((q - 1) / 2), q) + tau0) + 16384) >>> 15)
    }
    }

    static public func getTopEncodedPolynomial(out: Array<Int8>, in: Array<Int8>) {
    for (i in 0..out.size) {
        out[i] = (byte)(in[2 * i] + (in[(2 * i) + 1] << 4))
    }
    }

    static public func getDecodedSmallPolynomial(sp: Array<Int8>, encSP: Array<Int8>, p: Int64) {
    var x: Int8
    let spIndex: Int64 = 0
    let encSPIndex: Int64 = 0
    for (i in 0..p / 4) {
        x = encSP[encSPIndex++]
        sp[spIndex++] = (byte)((bToUnsignedInt(x) & 3) - 1)
        x >>>= 2
        sp[spIndex++] = (byte)((bToUnsignedInt(x) & 3) - 1)
        x >>>= 2
        sp[spIndex++] = (byte)((bToUnsignedInt(x) & 3) - 1)
        x >>>= 2
        sp[spIndex++] = (byte)((bToUnsignedInt(x) & 3) - 1)
    }
    x = encSP[encSPIndex]
    sp[spIndex] = (byte)((bToUnsignedInt(x) & 3) - 1)
    }

    static public func scalarMultiplicationInRQ(out: Array<Int16>, in: Array<Int16>, scalar: Int64, q: Int64) {
    for (i in 0..in.size) {
        out[i] = (short)getModFreeze(scalar * in[i], q)
    }
    }

    static public func transformRQToR3(out: Array<Int8>, in: Array<Int16>) {
    for (i in 0..in.size) {
        out[i] = (byte)getModFreeze(in[i], 3)
    }
    }

    static public func multiplicationInR3(h: Array<Int8>, finv3: Array<Int8>, g: Array<Int8>, p: Int64) {
    let fg: Array<Int8> = Array<Int8>(p + p - 1)
    var result: Int8
    int i, j
    while (i < p) {
        result = 0
        while (j <= i) {
            result = (byte) getModFreeze(result + (finv3[j] * g[i - j]), 3)
            j++
        }
        fg[i] = result
        i++
    }
    while (i < p + p - 1) {
        result = 0
        while (j < p) {
            result = (byte)getModFreeze(result + (finv3[j] * g[i - j]), 3)
            j++
        }
        fg[i] = result
        i++
    }
    while (i >= p) {
        fg[i - p] = (byte)getModFreeze(fg[i - p] + fg[i], 3)
        fg[i - p + 1] = (byte)getModFreeze(fg[i - p + 1] + fg[i], 3)
        i--
    }
    while (i < p) {
        h[i] = fg[i]
        i++
    }
    }

    static public func checkForSmallPolynomial(r: Array<Int8>, ev: Array<Int8>, p: Int64, w: Int64) {
    let weight: Int64 = 0
    var i = 0
    while (i != ev.size) {
        weight += ev[i] & 1
        i++
    }
    let mask: Int64 = checkNotEqualToZero(weight - w)
    for (i in 0..w) {
        r[i] = (byte)(((ev[i] ^ 1) & ~mask) ^ 1)
    }
    for (i in 0..p) {
        r[i] = (byte)(ev[i] & ~mask)
    }
    }

    static public func updateDiffMask(encR: Array<Int8>, rho: Array<Int8>, mask: Int64) {
    for (i in 0..encR.size) {
        encR[i] ^= mask & (encR[i] ^ rho[i])
    }
    }

    static public func getTopDecodedPolynomial(out: Array<Int8>, in: Array<Int8>) {
    for (i in 0..in.size) {
        out[2 * i] = (byte)(in[i] & 15)
        out[(2 * i) + 1] = (byte)(in[i] >>> 4)
    }
    }

    static public func right(out: Array<Int8>, aB: Array<Int16>, T: Array<Int8>, q: Int64, w: Int64, tau2: Int64, tau3: Int64) {
    for (i in 0..out.size) {
        out[i] = (byte)(-checkLessThanZero(getModFreeze(getModFreeze((tau3 * T[i]) - tau2, q) - aB[i] + (4 * w) + 1, q)))
    }
    }

    static public func getUnsignedDivMod(dividend: Int64, n: Int64): Array<Int64> {
    let x: Int64 = iToUnsignedLong(dividend)
    let v: Int64 = iToUnsignedLong(0x80000000)
    long q, qpart, mask
    v /= n
    q = 0
    qpart = (x * v) >>> 31
    x -= qpart * n
    q += qpart
    qpart = (x * v) >>> 31
    x -= qpart * n
    q += qpart
    x -= n
    q += 1
    mask = -(x >>> 63)
    x += mask & n
    q += mask
    return [toIntExact(q), toIntExact(x)]
    }

    static public func getSignedDivMod(x: Int64, n: Int64): Array<Int64> {
    int q, r, mask
    let div1: Array<Int64> = getUnsignedDivMod(toIntExact(0x80000000 + iToUnsignedLong(x)), n)
    let div2: Array<Int64> = getUnsignedDivMod(0x80000000, n)
    q = toIntExact(iToUnsignedLong(div1[0]) - iToUnsignedLong(div2[0]))
    r = toIntExact(iToUnsignedLong(div1[1]) - iToUnsignedLong(div2[1]))
    mask = -(r >>> 31)
    r += mask & n
    q += mask
    return [q, r]
    }

    static public func checkLessThanZero(x: Int64): Int64 {
    return -(int)(x >>> 31)
    }

    static public func checkNotEqualToZero(x: Int64): Int64 {
    let l: Int64 = iToUnsignedLong(x)
    l = -l
    return -(int)(l >>> 63)
    }

}