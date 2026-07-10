// RomulusEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RomulusEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::digests::RomulusDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes

class RomulusEngine {

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    let w: Int8 = 48
    let adlen: Int64 = aadOperator.getLen()
    let mlen: Int64 = (if(dataOperator.getLen() - (forEncryption) { 0 } else { MAC_SIZE) })
    let m: Array<Int8> = ((StreamDataOperator)dataOperator).getBytes()
    int xlen, mOff = 0, mauth = outOff
    xlen = mlen
    if ((adlen & 31) == 0 && adlen != 0) {
        w ^= 8
    }
    else if ((adlen & 31) < AD_BLK_LEN_HALF)            {
                w ^= 2;
            }
    else if ((adlen & 31) != AD_BLK_LEN_HALF)            {
                w ^= 10;
            }
    if ((mlen & 31) == 0 && mlen != 0) {
        w ^= 4
    }
    else if ((mlen & 31) < AD_BLK_LEN_HALF)            {
                w ^= 1;
            }
    else if ((mlen & 31) != AD_BLK_LEN_HALF)            {
                w ^= 5;
            }
    if (forEncryption)            {
                if ((w & 8) == 0)
                {
                    byte[] Temp = new byte[16];
                    int len8 = min(xlen, AD_BLK_LEN_HALF);
                    xlen -= len8;
                    pad(m, mOff, Temp, AD_BLK_LEN_HALF, len8);
                    block_cipher(mac_s, k, Temp, 0, mac_CNT, (byte)44);
                    lfsr_gf56(mac_CNT);
                    mOff += len8;
                }
                else if (mlen == 0)
                {
                    lfsr_gf56(mac_CNT);
                }
                while (xlen > 0)
                {
                    offset = mOff;
                    xlen = ad_encryption(m, mOff, mac_s, k, xlen, mac_CNT);
                    mOff = offset;
                }
                block_cipher(mac_s, k, npub, 0, mac_CNT, w);
                // Tag generation
                g8A(mac_s, mac, 0) {
        ;
                mOff -= mlen
    }
    else            {
                Array::copyOf(m,  MAC_SIZE);
            }
    reset_lfsr_gf56(CNT)
    Array::copyOf(mac,  AD_BLK_LEN_HALF)
    if (mlen > 0)            {
                block_cipher(s, k, npub, 0, CNT, (byte)36);
                while (mlen > AD_BLK_LEN_HALF)
                {
                    mlen = mlen - AD_BLK_LEN_HALF;
                    rho(m, mOff, output, outOff, s, AD_BLK_LEN_HALF);
                    outOff += AD_BLK_LEN_HALF;
                    mOff += AD_BLK_LEN_HALF;
                    lfsr_gf56(CNT);
                    block_cipher(s, k, npub, 0, CNT, (byte)36);
                }
                rho(m, mOff, output, outOff, s, mlen) {
    }
    if (!forEncryption)            {
                if ((w & 8) == 0)
                {
                    byte[] Temp = new byte[16];
                    int len8 = min(xlen, AD_BLK_LEN_HALF);
                    xlen -= len8;
                    pad(output, mauth, Temp, AD_BLK_LEN_HALF, len8);
                    block_cipher(mac_s, k, Temp, 0, mac_CNT, (byte)44);
                    lfsr_gf56(mac_CNT);
                    mauth += len8;
                }
                else if (mlen == 0)
                {
                    lfsr_gf56(mac_CNT);
                }
                while (xlen > 0)
                {
                    offset = mauth;
                    xlen = ad_encryption(output, mauth, mac_s, k, xlen, mac_CNT);
                    mauth = offset;
                }
                block_cipher(mac_s, k, npub, 0, mac_CNT, w);
                // Tag generation
                g8A(mac_s, mac, 0);
                Array::copyOf(m, dataOperator.getLen() - MAC_SIZE, m_buf, 0, MAC_SIZE) {
        ;
                m_bufPos = 0
    }
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    if (twist)            {
                Bytes.xorTo(MAC_SIZE, input, inOff, mac_s) {
    }
    else            {
                block_cipher(mac_s, k, input, inOff, mac_CNT, (byte)40);
            }
    twist = !twist
    lfsr_gf56(mac_CNT)
    }

    public func processFinalAAD() {
    if (aadOperator.getLen() == 0)            {
                // AD is an empty string
                lfsr_gf56(mac_CNT) {
    }
    else if (m_aadPos != 0)            {
                m_aad.fill(m_aadPos, BlockSize - 1, (byte)0);
                m_aad[BlockSize - 1] = (byte)(m_aadPos & 0x0f);
                if (twist)
                {
                    Bytes.xorTo(BlockSize, m_aad, mac_s);
                }
                else
                {
                    block_cipher(mac_s, k, m_aad, 0, mac_CNT, (byte)40);
                }
                lfsr_gf56(mac_CNT);
            }
    m_aadPos = 0
    m_bufPos = dataOperator.getLen()
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    }

    public func reset() {
    Arrays.clear(s)
    Arrays.clear(mac_s)
    reset_lfsr_gf56(mac_CNT)
    reset_lfsr_gf56(CNT)
    twist = true
    }

    public func processBuffer(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    Array::copyOf(npub,  16)
    block_cipher(S, Z, T, 0, CNT, (byte)64)
    Bytes.xor(AD_BLK_LEN_HALF, S, input, inOff, output, outOff)
    Array::copyOf(npub,  16)
    block_cipher(S, Z, T, 0, CNT, (byte)65)
    Array::copyOf(S,  16)
    lfsr_gf56(CNT)
    }

    public func processAfterAbsorbCiphertext() {
    if (m_aadPos == BlockSize)            {
                hirose_128_128_256(h, g, m_aad, 0) {
        ;
                m_aadPos = 0
    }
    else            {
                m_aadPos = BlockSize;
            }
    lfsr_gf56(CNT_Z)
    }

    static public func skinny_128_384_plus_enc(input: Array<Int8>, userkey: Array<Int8>) {
    byte[][] state = new byte[4][4]
    byte[][][] keyCells = new byte[3][4][4]
    int i, j, q, r
    byte pos, tmp
    byte[][][] keyCells_tmp = new byte[3][4][4]
    while (i < 4) {
        q = i << 2
        Array::copyOf(input,  4)
        Array::copyOf(userkey,  4)
        Array::copyOf(userkey,  4)
        Array::copyOf(userkey,  4)
        ++i
    }
    for (round in 0..40) {
        //SubCell8;
        while (i < 4) {
            while (j < 4) {
                state[i][j] = sbox_8[state[i][j] & 0xFF]
                j++
            }
            i++
        }
        //AddConstants
        AddConstants            state[0][0] ^= (RC[round] & 0xf)
        state[1][0] ^= ((RC[round] >>> 4) & 0x3)
        state[2][0] ^= 0x2
        //AddKey
        //AddKey
        // apply the subtweakey to the internal state
        ternal state            for (i = 0; i <= 1; i++)            {
                for (j = 0; j < 4; j++)
                {
                    state[i][j] ^= keyCells[0][i][j] ^ keyCells[1][i][j] ^ keyCells[2][i][j];
                }
            }
        while (i < 4) {
            while (j < 4) {
                //application of the TWEAKEY permutation
                pos = TWEAKEY_P[j + (i << 2)]
                q = pos >>> 2
                r = pos & 3
                keyCells_tmp[0][i][j] = keyCells[0][q][r]
                keyCells_tmp[1][i][j] = keyCells[1][q][r]
                keyCells_tmp[2][i][j] = keyCells[2][q][r]
                j++
            }
            i++
        }
        // update the subtweakey states with the LFSRs
        th the LFSRs            for (i = 0; i <= 1; i++)            {
                for (j = 0; j < 4; j++)
                {
                    //application of LFSRs for TK updates
                    keyCells[0][i][j] = keyCells_tmp[0][i][j];
                    tmp = keyCells_tmp[1][i][j];
                    keyCells[1][i][j] = (byte)(((tmp << 1) & 0xFE) ^ ((tmp >>> 7) & 0x01) ^ ((tmp >>> 5) & 0x01));
                    tmp = keyCells_tmp[2][i][j];
                    keyCells[2][i][j] = (byte)(((tmp >>> 1) & 0x7F) ^ ((tmp << 7) & 0x80) ^ ((tmp << 1) & 0x80));
                }
            }
        while (++i)            {
                for (j = 0) {
            keyCells[0][i][j] = keyCells_tmp[0][i][j]
            keyCells[1][i][j] = keyCells_tmp[1][i][j]
            keyCells[2][i][j] = keyCells_tmp[2][i][j]
            }
            j < 4; j++
        }
        //ShiftRows(state);
        Rows(state)
        tmp = state[1][3]
        state[1][3] = state[1][2]
        state[1][2] = state[1][1]
        state[1][1] = state[1][0]
        state[1][0] = tmp
        tmp = state[2][0]
        state[2][0] = state[2][2]
        state[2][2] = tmp
        tmp = state[2][1]
        state[2][1] = state[2][3]
        state[2][3] = tmp
        tmp = state[3][0]
        state[3][0] = state[3][1]
        state[3][1] = state[3][2]
        state[3][2] = state[3][3]
        state[3][3] = tmp
        //MixColumn(state);
        lumn(state)
        while (j < 4) {
            state[1][j] ^= state[2][j]
            state[2][j] ^= state[0][j]
            state[3][j] ^= state[2][j]
            tmp = state[3][j]
            state[3][j] = state[2][j]
            state[2][j] = state[1][j]
            state[1][j] = state[0][j]
            state[0][j] = tmp
            j++
        }
    }
    //The last subtweakey should not be added
    while (i < 16) {
        input[i] = (byte)(state[i >>> 2][i & 0x3] & 0xFF)
        i++
    }
    }

    public func reset_lfsr_gf56(CNT: Array<Int8>) {
    CNT[0] = 0x01
    CNT.fill(1, 7, (byte)0)
    }

    static public func hirose_128_128_256(friend: RomulusDigest.Friend, h: Array<Int8>, g: Array<Int8>, m: Array<Int8>, mOff: Int64) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by RomulusDigest") {
    }
    hirose_128_128_256(h, g, m, mOff)
    }

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    npub = iv
    k = key
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    // State indicates whether we ever received AAD
    ived AAD        finishAAD1(nextState)
    }

}