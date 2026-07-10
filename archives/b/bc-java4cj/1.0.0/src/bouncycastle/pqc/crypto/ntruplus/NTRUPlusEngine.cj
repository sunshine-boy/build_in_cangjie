// NTRUPlusEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusEngine
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes

class NTRUPlusEngine {

    public func genf_derand(f: Array<Int16>, finv: Array<Int16>, coins: Array<Int8>): Int64 {
    let buf: Array<Int8> = Array<Int8>(quarterN)
    shake256(buf, 0, buf.size, coins, 32)
    poly_cbd1(f, buf, 0)
    poly_triple(f, f)
    f[0] += 1
    poly_ntt(f)
    return poly_baseinv(finv, f)
    }

    public func poly_cbd1(r: Array<Int16>, buf: Array<Int8>, bufPos: Int64) {
    for (i in 0..eighthN) {
        let t1: Int64 = buf[bufPos + i] & 0xFF
        // Convert to unsigned
        let t2: Int64 = buf[bufPos + i + eighthN] & 0xFF
        for (j in 0..8) {
            r[pos + j] = (short)((t1 & 0x1) - (t2 & 0x1))
            t1 >>= 1
            t2 >>= 1
        }
    }
    }

    public func poly_triple(r: Array<Int16>, a: Array<Int16>) {
    for (i in 0..n) {
        r[i] = (short)(3 * a[i])
    }
    }

    public func poly_ntt(r: Array<Int16>) {
    short t1, t2, t3
    short zeta1, zeta2
    let k: Int64 = 1
    zeta1 = zetas[k++]
    for (i in 0..halfN) {
        t1 = fqmul(zeta1, r[pos])
        r[pos] = (short)(r[i] + r[pos] - t1)
        r[i] = (short)(r[i] + t1)
    }
    let baseStep: Int64 = params.getBaseStep()
    let minStep: Int64 = params.getMinStep()
    var step = n / 6
    while (step >= (baseStep << 1)) {
        let twoSteps: Int64 = step << 1
        let threeSteps: Int64 = twoSteps + step
        for (start in 0..n) {
            zeta1 = zetas[k++]
            zeta2 = zetas[k++]
            for (i in 0..start + step) {
                t1 = fqmul(zeta1, r[pos1])
                t2 = fqmul(zeta2, r[pos2])
                t3 = fqmul(OMEGA, (short)(t1 - t2))
                r[pos2] = (short)(r[i] - t1 - t3)
                r[pos1] = (short)(r[i] - t2 + t3)
                r[i] = (short)(r[i] + t1 + t2)
            }
        }
        step /= 3
    }
    // Final butterflies: step from 24 down to 3
    down to 3        for (int step = baseStep; step >= minStep; step >>= 1)        {
            for (int start = 0; start < n; start += (step << 1))
            {
                zeta1 = zetas[k++];

                for (int i = start, pos = start + step; i < start + step; i++, pos++)
                {
                    t1 = fqmul(zeta1, r[pos]);
                    r[pos] = barrett_reduce((short)(r[i] - t1));
                    r[i] = barrett_reduce((short)(r[i] + t1));
                }
            }
        }
    }

    public func fqmul(a: Int16, b: Int16): Int16 {
    return montgomery_reduce((int)a * b)
    }

    public func montgomery_reduce(a: Int64): Int16 {
    return ((a - (short)(a * QINV) * Q) >> 16).toInt16()
    }

    public func barrett_reduce(a: Int16): Int16 {
    return (a - ((V * a + (1 << 25)) >> 26) * Q).toInt16()
    }

    public func poly_baseinv(r: Array<Int16>, a: Array<Int16>): Int64 {
    if (n == 864)        {
            // Special handling for N=864 with 3-coefficient blocks
            for (int i = 0, pos = 0, zetaOff = zetaOffset; i < n / 6; ++i, pos += 6, zetaOff++)
            {
                // Use baseinv3 for 3-coefficient blocks
                if (baseinv3(r, pos, a, pos, zetas[zetaOff]) == 1)
                {
                    r.fill((short)0);
                    return 1;
                }

                if (baseinv3(r, pos + 3, a, pos + 3, (short)-zetas[zetaOff]) == 1)
                {
                    r.fill((short)0) {
        ;
                    return 1;
                }
            }
    }
    else        {
            // Use existing logic for N=768 and N=1152
            for (int i = 0, pos = 0, zetaOff = zetaOffset; i < eighthN; ++i, pos += 8, zetaOff++)
            {
                if (baseinv(r, pos, a, pos, zetas[zetaOff]) == 1)
                {
                    r.fill((short)0);
                    return 1;
                }

                if (baseinv(r, pos + 4, a, pos + 4, (short)-zetas[zetaOff]) == 1)
                {
                    r.fill((short)0);
                    return 1;
                }
            }
        }
    return 0
    }

    public func baseinv3(r: Array<Int16>, rPos: Int64, a: Array<Int16>, aPos: Int64, zeta: Int16): Int64 {
    let a0: Int16 = a[aPos], a1 = a[aPos + 1], a2 = a[aPos + 2]
    let r0: Int16 = montgomery_reduce(a1 * a2)
    let r1: Int16 = montgomery_reduce(a2 * a2)
    let r2: Int16 = montgomery_reduce(a1 * a1 - a0 * a2)
    r0 = montgomery_reduce(a0 * a0 - r0 * zeta)
    r1 = montgomery_reduce(r1 * zeta - a0 * a1)
    let t: Int16 = montgomery_reduce(r2 * a1 + r1 * a2)
    t = montgomery_reduce(t * zeta + r0 * a0)
    if (t == 0) {
        return 1; // Not invertible
    }
    t = fqinv(t)
    t = montgomery_reduce(t * RINV)
    r[rPos] = montgomery_reduce(r0 * t)
    r[rPos + 1] = montgomery_reduce(r1 * t)
    r[rPos + 2] = montgomery_reduce(r2 * t)
    return 0
    // Success
    }

    public func baseinv(r: Array<Int16>, rOff: Int64, a: Array<Int16>, aOff: Int64, zeta: Int16): Int64 {
    let a0: Int16 = a[aOff], a1 = a[aOff + 1], a2 = a[aOff + 2], a3 = a[aOff + 3]
    short t0, t1, t2, t3
    t0 = montgomery_reduce(a2 * a2 - 2 * a1 * a3)
    t1 = montgomery_reduce(a3 * a3)
    t0 = montgomery_reduce(a0 * a0 + t0 * zeta)
    t1 = montgomery_reduce(a1 * a1 + t1 * zeta - 2 * a0 * a2)
    t2 = montgomery_reduce(t1 * zeta)
    t3 = montgomery_reduce(t0 * t0 - t1 * t2)
    if (t3 == 0) {
        return 1
    }
    let r0: Int16 = montgomery_reduce(a0 * t0 + a2 * t2)
    let r1: Int16 = montgomery_reduce(a3 * t2 + a1 * t0)
    let r2: Int16 = montgomery_reduce(a2 * t0 + a0 * t1)
    let r3: Int16 = montgomery_reduce(a1 * t1 + a3 * t0)
    t3 = fqinv(t3)
    t3 = montgomery_reduce(t3 * RINV)
    r[rOff] = montgomery_reduce(r0 * t3)
    r[rOff + 1] = (short)-montgomery_reduce(r1 * t3)
    r[rOff + 2] = montgomery_reduce(r2 * t3)
    r[rOff + 3] = (short)-montgomery_reduce(r3 * t3)
    return 0
    }

    public func shake256(output: Array<Int8>, outOff: Int64, outLen: Int64, input: Array<Int8>, inLen: Int64) {
    shakeDigest.update(input, 0, inLen)
    shakeDigest.doFinal(output, outOff, outLen)
    }

    public func fqinv(a: Int16): Int16 {
    short t1, t2, t3
    // Follow the exact exponentiation sequence from the original C code
    // This efficiently computes a^(q-2) mod q using a fixed addition chain.
    al C coden chain.        t1 = fqmul(a, a)
    // a^2
    t2 = fqmul(t1, t1)
    // a^4
    t2 = fqmul(t2, t2)
    // a^8
    t3 = fqmul(t2, t2)
    // a^16
    t1 = fqmul(t1, t2)
    // a^10
    t2 = fqmul(t1, t3)
    // a^26
    t2 = fqmul(t2, t2)
    // a^52
    t2 = fqmul(t2, a)
    // a^53
    t1 = fqmul(t1, t2)
    // a^63
    t2 = fqmul(t2, t2)
    // a^106
    t2 = fqmul(t2, t2)
    // a^212
    t2 = fqmul(t2, t2)
    // a^424
    t2 = fqmul(t2, t2)
    // a^848
    t2 = fqmul(t2, t2)
    // a^1696
    t2 = fqmul(t2, t2)
    // a^3392
    t2 = fqmul(t2, t1)
    // a^3455
    return t2
    }

    public func poly_basemul(r: Array<Int16>, a: Array<Int16>, b: Array<Int16>) {
    for (i in 0..n / doubleBlockSize) {
        basemul(r, doubleBlockSize * i, a, doubleBlockSize * i, b, doubleBlockSize * i, zetas[zetaOffset + i])
        basemul(r, doubleBlockSize * i + blockSize, a, doubleBlockSize * i + blockSize, b, doubleBlockSize * i + blockSize, (short)-zetas[zetaOffset + i])
    }
    }

    public func poly_tobytes(r: Array<Int8>, rOff: Int64, a: Array<Int16>) {
    int t0, t1
    for (i in 0..halfN) {
        t0 = a[inOff++]
        t0 += (t0 >> 15) & Q
        t1 = a[inOff++]
        t1 += (t1 >> 15) & Q
        // Pack two 13-bit coefficients into three bytes
        o three bytes            r[outOff++] = (byte)(t0)
        // Lower 8 bits of first coefficient
        r[outOff++] = (byte)((t0 >> 8) | (t1 << 4))
        // Upper 5 bits of t0, lower 4 bits of t1
        r[outOff++] = (byte)(t1 >> 4)
        // Upper 8 bits of t1
    }
    }

    public func geng_derand(g: Array<Int16>, ginv: Array<Int16>, coins: Array<Int8>): Int64 {
    let buf: Array<Int8> = Array<Int8>(quarterN)
    shake256(buf, 0, buf.size, coins, 32)
    poly_cbd1(g, buf, 0)
    poly_triple(g, g)
    poly_ntt(g)
    return poly_baseinv(ginv, g)
    }

    public func crypto_kem_keypair_derand(pk: Array<Int8>, sk: Array<Int8>, f: Array<Int16>, finv: Array<Int16>, g: Array<Int16>, ginv: Array<Int16>) {
    let h: Array<Int16> = Array<Int16>(n)
    let hinv: Array<Int16> = Array<Int16>(n)
    // Compute h = g * finv (in NTT domain)
    // Compute hinv = f * ginv (in NTT domain)
    // Serialize h to get the public key
    // Serialize f to the first part of the secret key
    // Serialize hinv to the second part of the secret key (offset by NTRUPLUS_POLYBYTES)
    // Compute hash of public key and store in the third part of secret key
    T domain)        poly_basemul(h, g, finv);T domain)        poly_basemul(hinv, f, ginv);ublic key        poly_tobytes(pk, 0, h);ecret key        poly_tobytes(sk, 0, f);OLYBYTES)        poly_tobytes(sk, polyBytes, hinv);ecret key        shake256(sk, polyBytes << 1, 32, hash_f_domain, pk, 0, polyBytes)
    }

    public func poly_sotp_encode(r: Array<Int16>, msg: Array<Int8>, buf: Array<Int8>) {
    Bytes.xorTo(eighthN, msg, buf)
    poly_cbd1(r, buf, 0)
    }

    public func poly_frombytes(r: Array<Int16>, a: Array<Int8>, aPos: Int64) {
    for (i in 0..halfN) {
        r[outOff++] = (short)(((a[inOff] & 0xFF) | ((a[inOff + 1] & 0xFF) << 8)) & 0xFFF)
        r[outOff++] = (short)(((a[inOff + 1] & 0xFF) >> 4 | ((a[inOff + 2] & 0xFF) << 4)) & 0xFFF)
    }
    }

    public func poly_basemul_add(r: Array<Int16>, a: Array<Int16>, b: Array<Int16>, c: Array<Int16>) {
    for (i in 0..n / doubleBlockSize) {
        basemul_add(r, pos, a, pos, b, pos, c, pos, zetas[zetaOff], blockSize)
        pos += blockSize
        basemul_add(r, pos, a, pos, b, pos, c, pos, (short)-zetas[zetaOff], blockSize)
        pos += blockSize
    }
    }

    public func basemul_add(r: Array<Int16>, rPos: Int64, a: Array<Int16>, aPos: Int64, b: Array<Int16>, bPos: Int64, c: Array<Int16>, cPos: Int64, zeta: Int16, blockSize: Int64) {
    // Common multiplication core
    ion core        multiplyCore(r, rPos, a, aPos, b, bPos, zeta, blockSize)
    // Addition and final scaling
    l scaling        finalizeWithAddition(r, rPos, c, cPos, blockSize)
    }

    public func basemul(r: Array<Int16>, rPos: Int64, a: Array<Int16>, aPos: Int64, b: Array<Int16>, bPos: Int64, zeta: Int16) {
    // Common multiplication core
    ion core        multiplyCore(r, rPos, a, aPos, b, bPos, zeta, blockSize)
    // Final scaling (multiplication only)
    ion only)        finalizeMultiplication(r, rPos, blockSize)
    }

    public func multiplyCore(r: Array<Int16>, rPos: Int64, a: Array<Int16>, aPos: Int64, b: Array<Int16>, bPos: Int64, zeta: Int16, blockSize: Int64) {
    // Extract common coefficients (a0, a1, a2, b0, b1, b2)
    b1, b2)        short a0 = a[aPos], a1 = a[aPos + 1], a2 = a[aPos + 2];        short b0 = b[bPos], b1 = b[bPos + 1], b2 = b[bPos + 2];        int temp;        if (blockSize == 4)        {
            // 4-coefficient specific logic
            short a3 = a[aPos + 3];
            short b3 = b[bPos + 3];

            // High-degree terms
            temp = (int)a1 * b3 + (int)a2 * b2 + (int)a3 * b1;
            r[rPos] = montgomery_reduce(temp);

            temp = (int)a2 * b3 + (int)a3 * b2;
            r[rPos + 1] = montgomery_reduce(temp);

            temp = (int)a3 * b3;
            temp = montgomery_reduce(temp);

            // Apply zeta to middle terms
            temp = temp * zeta + (int)a0 * b2 + (int)a1 * b1 + (int)a2 * b0;
            r[rPos + 2] = montgomery_reduce(temp);

            // Compute r3 term
            temp = (int)a0 * b3 + (int)a1 * b2 + (int)a2 * b1 + (int)a3 * b0;
            r[rPos + 3] = montgomery_reduce(temp);
        }
    else        {
            // 3-coefficient specific logic
            // High-degree terms
            temp = (int)a2 * b1 + (int)a1 * b2;
            r[rPos] = montgomery_reduce(temp);

            temp = (int)a2 * b2;
            r[rPos + 1] = montgomery_reduce(temp);

            // Compute r2 term
            temp = (int)a2 * b0 + (int)a1 * b1 + (int)a0 * b2;
            r[rPos + 2] = montgomery_reduce(temp);
        }
    // Common low-degree terms (apply zeta to r0 and r1)
    0 and r1)        temp = (int)r[rPos] * zeta + (int)a0 * b0;        r[rPos] = montgomery_reduce(temp);        temp = (int)r[rPos + 1] * zeta + (int)a0 * b1 + (int)a1 * b0;        r[rPos + 1] = montgomery_reduce(temp)
    }

    public func finalizeWithAddition(r: Array<Int16>, rPos: Int64, c: Array<Int16>, cPos: Int64, blockSize: Int64) {
    // Multiply the addend c[cPos] by R *reduced mod q* (the constant R = -147), exactly as the
    // reference does (NTRUPLUS_R). Using the unreduced literal 2^16 here is congruent mod q -- so
    // KAT output is unchanged -- but ~445x larger, so for a centred c[cPos] near +/-(q-1)/2 the
    // term c[cPos] * 2^16 pushes |temp| past montgomery_reduce's valid input range (+/- q * 2^15).
    // montgomery_reduce then returns a value outside (-Q, Q); poly_tobytes folds only a single +Q,
    // so a result below -Q is packed incorrectly, corrupting that ciphertext coefficient and making
    // roughly 0.2% of encapsulations fail to decapsulate. With R reduced, |temp| stays well inside
    // the valid range and the result is always a correct in-range representative.
    y as the q -- so1)/2 the* 2^15).ngle +Q,d makingl insidentative.        for (int i = 0; i < blockSize; i++)        {
            int temp = c[cPos++] * R + (int)r[rPos] * RSQ;
            r[rPos++] = montgomery_reduce(temp);
        }
    }

    public func finalizeMultiplication(r: Array<Int16>, rPos: Int64, blockSize: Int64) {
    for (i in 0..blockSize) {
        r[rPos] = montgomery_reduce((int)r[rPos++] * RSQ)
    }
    }

    public func crypto_kem_enc_derand(ct: Array<Int8>, ctPos: Int64, ss: Array<Int8>, ssPos: Int64, pk: Array<Int8>, pkPos: Int64, coins: Array<Int8>, coinsPos: Int64) {
    let msg: Array<Int8> = Array<Int8>(eighthN + SSBytes)
    let buf1: Array<Int8> = Array<Int8>(SSBytes + quarterN)
    let buf2: Array<Int8> = Array<Int8>(polyBytes)
    let c: Array<Int16> = Array<Int16>(n)
    let h: Array<Int16> = Array<Int16>(n)
    let r: Array<Int16> = Array<Int16>(n)
    let m: Array<Int16> = Array<Int16>(n)
    // Copy first n/8 bytes of coins to msg
    ns to msg        Array::copyOf(coins,  eighthN)
    // Compute hash_f of pk and store in remaining part of msg
    rt of msg        shake256(msg, eighthN, 32, hash_f_domain, pk, pkPos, polyBytes)
    // Compute hash_h of msg, result in buf1
    t in buf1        shake256(buf1, 0, buf1.size, hash_h_domain, msg, 0, msg.size)
    // Generate r from second part of buf1
    of buf1        poly_cbd1(r, buf1, SSBytes)
    poly_ntt(r)
    // Convert r to bytes and then hash_g
    en hash_g        poly_tobytes(buf2, 0, r)
    shake256(buf2, 0, quarterN, hash_g_domain, buf2, 0, polyBytes)
    // Generate m by encoding msg and buf2
    and buf2        poly_sotp_encode(m, msg, buf2)
    poly_ntt(m)
    // Convert pk to polynomial h
    ynomial h        poly_frombytes(h, pk, pkPos)
    // Compute c = h*r + m in NTT domain
    TT domain        poly_basemul_add(c, h, r, m)
    // Convert c to ciphertext
    iphertext        poly_tobytes(ct, ctPos, c)
    // Copy first ssBytes of buf1 to ss
    uf1 to ss        Array::copyOf(buf1,  SSBytes)
    }

    public func poly_invntt(r: Array<Int16>) {
    short t1, t2, t3
    short zeta1, zeta2
    short a1, a2
    var k: Int64
    if (n == 768)        {
            a1 = (short)-811;
            a2 = (short) {
        -1622;
            k = 191
    }
    else        {
            a1 = (short)-1693;
            a2 = (short)71;
            k = 287;
        }
    let minStep: Int64 = params.getMinStep()
    let baseStep: Int64 = params.getBaseStep()
    while (minStep <<= 1)        {
            for (int start = 0) {
        )            {
                zeta1 = zetas[k--];
                for (int i = start, pos = start + minStep; i < start + minStep; i++, pos++)
                {
                    t1 = r[pos];
                    r[pos] = fqmul(zeta1, (short)(t1 - r[i]));
                    r[i] = barrett_reduce((short)(r[i] + t1));
                }
            }
        start < n; start += (minStep << 1
    }
    for (step in 0..= n / 6) {
        let twoStep: Int64 = step << 1
        for (start in 0..n) {
            zeta2 = zetas[k--]
            zeta1 = zetas[k--]
            for (i in 0..start + step) {
                t1 = fqmul(OMEGA, (short)(r[pos1] - r[i]))
                t2 = fqmul(zeta1, (short)(r[pos2] - r[i] + t1))
                t3 = fqmul(zeta2, (short)(r[pos2] - r[pos1] - t1))
                r[i] = barrett_reduce((short)(r[i] + r[pos1] + r[pos2]))
                r[pos1] = t2
                r[pos2] = t3
            }
        }
    }
    for (i in 0..halfN) {
        t1 = (short)(r[i] + r[i + halfN])
        t2 = fqmul((short)-1665, (short)(r[i] - r[i + halfN]))
        r[i] = fqmul(a1, (short)(t1 - t2))
        r[i + halfN] = fqmul(a2, t2)
    }
    }

    public func poly_crepmod3(r: Array<Int16>, a: Array<Int16>) {
    for (i in 0..n) {
        r[i] = crepmod3(a[i])
    }
    }

    public func crepmod3(a: Int16): Int16 {
    var t: Int16
    final short v = (short)(((1 << 15) + 1) / 3)
    // Reduce a to range [0, q-1]
    // Center around 0: subtract (q+1)/2
    [0, q-1] (q+1)/2        a += (short)(((a >> 15) & Q) - QPlus1_Half)
    // If negative, add q back
    // Subtract (q-1)/2 to get centered around 0
    d q backaround 0        a += (short)(((a >> 15) & Q) - QMinus1_Half)
    // Barrett reduction for mod 3
    for mod 3        t = (short)((v * a + (1 << 14)) >> 15)
    t *= 3
    return (a - t).toInt16()
    }

    public func poly_sub(r: Array<Int16>, a: Array<Int16>, b: Array<Int16>) {
    for (i in 0..n) {
        r[i] = (short)(a[i] - b[i])
    }
    }

    public func poly_sotp_decode(msg: Array<Int8>, a: Array<Int16>, buf: Array<Int8>): Int64 {
    let r: Int64 = 0
    var mask: Int8
    for (i in 0..eighthN) {
        let t1: Int64 = buf[i] & 0xFF
        // Convert to unsigned
        let t2: Int64 = buf[i + eighthN] & 0xFF
        let t3: Int8 = 0
        for (j in 0..8) {
            let t4: Int64 = t2 & 0x1
            t4 += a[8 * i + j]
            r |= t4
            t4 = (t4 ^ t1) & 0x1
            t3 ^= (byte)(t4 << j)
            t1 >>= 1
            t2 >>= 1
        }
        msg[i] = t3
    }
    r = r >> 1
    r = (-r) >> 31
    // This is the C trick: -(uint32_t)r) >> 31
    mask = (byte)(r - 1);        for (int i = 0
    i < eighthN
    i++)        {
            msg[i] &= mask;
        }
    return r
    }

    public func verify(a: Array<Int8>, b: Array<Int8>, len: Int64): Int64 {
    let acc: Int64 = 0
    for (i in 0..len) {
        acc |= (a[i] ^ b[i]) & 0xFF
    }
    // Return 0 if equal, 1 otherwise, without branching on the (secret-derived) comparison
    // result: the decapsulation fail flag feeds a constant-time cmov, so a branch here would
    // reintroduce a Fujisaki-Okamoto decryption-failure timing oracle. acc is in [0,255], so
    // -acc has its sign bit set iff acc != 0 (the 32-bit form of the C trick (-acc) >> 63).
    omparisonre would255], so >> 63).        return (-acc) >>> 31
    }

    public func crypto_kem_dec(ss: Array<Int8>, ssPos: Int64, ct: Array<Int8>, ctPos: Int64, sk: Array<Int8>, skPos: Int64) {
    let msg: Array<Int8> = Array<Int8>(eighthN + SSBytes)
    let buf1: Array<Int8> = Array<Int8>(polyBytes)
    let buf2: Array<Int8> = Array<Int8>(polyBytes)
    let buf3: Array<Int8> = Array<Int8>(polyBytes + SSBytes)
    var fail: Int64
    let c: Array<Int16> = Array<Int16>(n)
    let f: Array<Int16> = Array<Int16>(n)
    let hinv: Array<Int16> = Array<Int16>(n)
    let r1: Array<Int16> = Array<Int16>(n)
    let r2: Array<Int16> = Array<Int16>(n)
    let m1: Array<Int16> = Array<Int16>(n)
    let m2: Array<Int16> = Array<Int16>(n)
    // Load ciphertext and secret key components
    omponents        poly_frombytes(c, ct, ctPos)
    poly_frombytes(f, sk, skPos)
    poly_frombytes(hinv, sk, skPos + polyBytes)
    // m1 = c * f
    1 = c * f        poly_basemul(m1, c, f)
    poly_invntt(m1)
    // Convert from NTT domain
    poly_crepmod3(m1, m1)
    // Reduce mod 3
    // m2 = NTT(m1)
    = NTT(m1)        Array::copyOf(m1,  n)
    poly_ntt(m2)
    // c = c - m2
    = c - m2        poly_sub(c, c, m2)
    // r2 = c * hinv
    c * hinv        poly_basemul(r2, c, hinv)
    // Convert r2 to bytes and hash
    and hash        poly_tobytes(buf1, 0, r2)
    shake256(buf2, 0, quarterN, hash_g_domain, buf1, 0, polyBytes)
    // Decode message
    e message        fail = poly_sotp_decode(msg, m1, buf2)
    // Append hash of pk from secret key
    ecret key        Array::copyOf(sk,  SSBytes)
    // Hash H
    // Hash H
    shake256(buf3, 0, buf3.size, hash_h_domain, msg, 0, msg.size)
    // Generate r1 from second part of buf3
    t of buf3        poly_cbd1(r1, buf3, SSBytes)
    poly_ntt(r1)
    poly_tobytes(buf2, 0, r1)
    // Verify that buf1 (from r2) equals buf2 (from r1)
    (from r1)        fail |= verify(buf1, buf2, polyBytes)
    // Copy shared secret, zeroing on failure
    n failure        cmov(ss, buf3, ssPos, SSBytes, fail)
    }

}