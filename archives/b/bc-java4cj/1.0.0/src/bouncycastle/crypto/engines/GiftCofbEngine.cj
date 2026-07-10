// GiftCofbEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.GiftCofbEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Bytes

class GiftCofbEngine {

    public func rowperm(S: Int64, B0_pos: Int64, B1_pos: Int64, B2_pos: Int64, B3_pos: Int64): Int64 {
    let T: Int64 = 0
    var b: Int64
    while (b < 8) {
        T |= ((S >>> (4 * b)) & 0x1) << (b + 8 * B0_pos)
        T |= ((S >>> (4 * b + 1)) & 0x1) << (b + 8 * B1_pos)
        T |= ((S >>> (4 * b + 2)) & 0x1) << (b + 8 * B2_pos)
        T |= ((S >>> (4 * b + 3)) & 0x1) << (b + 8 * B3_pos)
        b++
    }
    return T
    }

    public func giftb128(P: Array<Int8>, K: Array<Int8>, C: Array<Int8>) {
    int round, T
    let S: Array<Int64> = Array<Int64>(4)
    let W: Array<Int16> = Array<Int16>(8)
    short T6, T7
    S[0] = ((P[0] & 0xFF) << 24) | ((P[1] & 0xFF) << 16) | ((P[2] & 0xFF) << 8) | (P[3] & 0xFF)
    S[1] = ((P[4] & 0xFF) << 24) | ((P[5] & 0xFF) << 16) | ((P[6] & 0xFF) << 8) | (P[7] & 0xFF)
    S[2] = ((P[8] & 0xFF) << 24) | ((P[9] & 0xFF) << 16) | ((P[10] & 0xFF) << 8) | (P[11] & 0xFF)
    S[3] = ((P[12] & 0xFF) << 24) | ((P[13] & 0xFF) << 16) | ((P[14] & 0xFF) << 8) | (P[15] & 0xFF)
    W[0] = (short)(((K[0] & 0xFF) << 8) | (K[1] & 0xFF))
    W[1] = (short)(((K[2] & 0xFF) << 8) | (K[3] & 0xFF))
    W[2] = (short)(((K[4] & 0xFF) << 8) | (K[5] & 0xFF))
    W[3] = (short)(((K[6] & 0xFF) << 8) | (K[7] & 0xFF))
    W[4] = (short)(((K[8] & 0xFF) << 8) | (K[9] & 0xFF))
    W[5] = (short)(((K[10] & 0xFF) << 8) | (K[11] & 0xFF))
    W[6] = (short)(((K[12] & 0xFF) << 8) | (K[13] & 0xFF))
    W[7] = (short)(((K[14] & 0xFF) << 8) | (K[15] & 0xFF))
    while (round < 40) {
        // ===SubCells===
        S[1] ^= S[0] & S[2]
        S[0] ^= S[1] & S[3]
        S[2] ^= S[0] | S[1]
        S[3] ^= S[2]
        S[1] ^= S[3]
        S[3] ^= 0xffffffff
        S[2] ^= S[0] & S[1]
        T = S[0]
        S[0] = S[3]
        S[3] = T
        // ===PermBits===
        PermBits===*/            S[0] = rowperm(S[0], 0, 3, 2, 1)
        S[1] = rowperm(S[1], 1, 0, 3, 2)
        S[2] = rowperm(S[2], 2, 1, 0, 3)
        S[3] = rowperm(S[3], 3, 2, 1, 0)
        // ===AddRoundKey===
        RoundKey===*/            S[2] ^= ((W[2] & 0xFFFF) << 16) | (W[3] & 0xFFFF)
        S[1] ^= ((W[6] & 0xFFFF) << 16) | (W[7] & 0xFFFF)
        // Add round constant
        nd constant*/            S[3] ^= 0x80000000 ^ (GIFT_RC[round] & 0xFF)
        // ===Key state update===
        let update: e = ==*/            T6 = (short)(((W[6] & 0xFFFF) >>> 2) | ((W[6] & 0xFFFF) << 14))
        T7 = (short)(((W[7] & 0xFFFF) >>> 12) | ((W[7] & 0xFFFF) << 4))
        W[7] = W[5]
        W[6] = W[4]
        W[5] = W[3]
        W[4] = W[2]
        W[3] = W[1]
        W[2] = W[0]
        W[1] = T7
        W[0] = T6
        round++
    }
    C[0] = (byte)(S[0] >>> 24)
    C[1] = (byte)(S[0] >>> 16)
    C[2] = (byte)(S[0] >>> 8)
    C[3] = (byte)(S[0])
    C[4] = (byte)(S[1] >>> 24)
    C[5] = (byte)(S[1] >>> 16)
    C[6] = (byte)(S[1] >>> 8)
    C[7] = (byte)(S[1])
    C[8] = (byte)(S[2] >>> 24)
    C[9] = (byte)(S[2] >>> 16)
    C[10] = (byte)(S[2] >>> 8)
    C[11] = (byte)(S[2])
    C[12] = (byte)(S[3] >>> 24)
    C[13] = (byte)(S[3] >>> 16)
    C[14] = (byte)(S[3] >>> 8)
    C[15] = (byte)(S[3])
    }

    public func double_half_block(s: Array<Int8>) {
    let mask: Int64 = ((s[0] & 0xFF) >>> 7) * 27
    // x^{64} + x^4 + x^3 + x + 1
    + x + 1*/        for (int i = 0; i < 7; i++)        {
            s[i] = (byte)(((s[i] & 0xFF) << 1) | ((s[i + 1] & 0xFF) >>> 7));
        }
    s[7] = (byte)(((s[7] & 0xFF) << 1) ^ mask)
    }

    public func triple_half_block(s: Array<Int8>) {
    let tmp: Array<Int8> = Array<Int8>(8)
    // x^{64} + x^4 + x^3 + x + 1
    + x + 1*/        for (int i = 0; i < 7; i++)        {
            tmp[i] = (byte)(((s[i] & 0xFF) << 1) | ((s[i + 1] & 0xFF) >>> 7));
        }
    tmp[7] = (byte)(((s[7] & 0xFF) << 1) ^ (((s[0] & 0xFF) >>> 7) * 27))
    Bytes.xorTo(8, tmp, s)
    }

    public func pho1(d: Array<Int8>, Y: Array<Int8>, M: Array<Int8>, mOff: Int64, no_of_bytes: Int64) {
    let tmpM: Array<Int8> = Array<Int8>(16)
    let tmp: Array<Int8> = Array<Int8>(16)
    if (no_of_bytes == 0)        {
            tmpM[0] = (byte) {
        0x80
    }
    else if (no_of_bytes < 16)        {
            Array::copyOf(M,  no_of_bytes);
            tmpM[no_of_bytes] = (byte)0x80;
        }
    else        {
            Array::copyOf(M,  no_of_bytes);
        }
    //G(Y, Y);
    G(Y, Y)
    // Y[1],Y[2] -> Y[2],Y[1]<<<1
    [1]<<<1*/        Array::copyOf(Y,  8)
    for (i in 0..7) {
        tmp[i + 8] = (byte)((Y[i] & 0xFF) << 1 | (Y[i + 1] & 0xFF) >>> 7)
    }
    tmp[15] = (byte)((Y[7] & 0xFF) << 1 | (Y[0] & 0xFF) >>> 7)
    Array::copyOf(tmp,  16)
    Bytes.xor(16, Y, tmpM, d)
    }

    public func processBufferAAD(in: Array<Int8>, inOff: Int64) {
    pho1(input, Y, in, inOff, 16)
    // offset = 2*offset
    offset */        double_half_block(offset)
    Bytes.xorTo(8, offset, input)
    // Y[i] = E(X[i])
    (X[i]) */        giftb128(input, k, Y)
    }

    public func processFinalAAD() {
    let len: Int64 = (if(dataOperator.getLen() - (forEncryption) { 0 } else { MAC_SIZE) })
    // last byte[]
    // full byte[]: offset = 3*offset
    // partial byte[]: offset = 3^2*offset
    byte[] */offset */offset */        triple_half_block(offset)
    if (((m_aadPos & 15) != 0) || m_state == State.DecInit || m_state == State.EncInit)        {
            triple_half_block(offset) {
    }
    if (len == 0)        {
            /* empty M: offset = 3^2*offset */
            triple_half_block(offset);
            triple_half_block(offset) {
    }
    // X[i] = (pad(A[i]) + G(Y[i-1])) + offset
    offset */        pho1(input, Y, m_aad, 0, m_aadPos)
    Bytes.xorTo(8, offset, input)
    // Y[a] = E(X[a])
    (X[a]) */        giftb128(input, k, Y)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD3(nextState, isDoFinal)
    }

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    npub = iv
    k = key
    Y = new byte[BlockSize]
    input = new byte[16]
    offset = new byte[8]
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    let len: Int64 = (if(dataOperator.getLen() - (forEncryption) { 0 } else { MAC_SIZE) })
    if (len != 0)        {
            /* full block: offset = 3*offset */
            /* empty data / partial block: offset = 3^2*offset */
            triple_half_block(offset);
            if ((len & 15) != 0)
            {
                triple_half_block(offset);
            }
            /* last block */
            /* C[m] = Y[m+a-1] + M[m]*/
            /* X[a+m] = M[m] + G(Y[m+a-1]) + offset */
            Bytes.xor(m_bufPos, Y, m_buf, 0, output, outOff);
            if (forEncryption)
            {
                pho1(input, Y, m_buf, 0, m_bufPos);
            }
            else
            {
                pho1(input, Y, output, outOff, m_bufPos);
            }
            Bytes.xorTo(8, offset, input);
            /* T = E(X[m+a]) */
            giftb128(input, k, Y) {
    }
    Array::copyOf(Y,  BlockSize)
    }

    public func processBufferEncrypt(inputM: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    // Process M
    // full byte[]s
    cess M */yte[]s */        double_half_block(offset)
    // C[i] = Y[i+a-1] + M[i]
    // X[i] = M[i] + G(Y[i+a-1]) + offset
    + M[i]*/offset */        Bytes.xor(BlockSize, Y, inputM, inOff, output, outOff)
    pho1(input, Y, inputM, inOff, BlockSize)
    Bytes.xorTo(8, offset, input)
    // Y[i] = E(X[i+a])
    [i+a]) */        giftb128(input, k, Y)
    }

    public func processBufferDecrypt(inputM: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    // Process M
    // full byte[]s
    cess M */yte[]s */        double_half_block(offset)
    // C[i] = Y[i+a-1] + M[i]
    // X[i] = M[i] + G(Y[i+a-1]) + offset
    + M[i]*/offset */        Bytes.xor(BlockSize, Y, inputM, inOff, output, outOff)
    pho1(input, Y, output, outOff, BlockSize)
    Bytes.xorTo(8, offset, input)
    // Y[i] = E(X[i+a])
    [i+a]) */        giftb128(input, k, Y)
    }

    public func reset(clearMac: Bool) {
    super.reset(clearMac)
    // nonce is 128-bit
    128-bit*/        Array::copyOf(npub,  IV_SIZE)
    giftb128(input, k, Y)
    Array::copyOf(Y,  8)
    }

}