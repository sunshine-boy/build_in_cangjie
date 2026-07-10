// PhotonBeetleEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.PhotonBeetleEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::digests::PhotonBeetleDigest
use bouncycastle::util::Bytes

class PhotonBeetleEngine {

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    K = key
    N = iv
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    photonPermutation(state)
    Bytes.xorTo(BlockSize, input, inOff, state)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD3(nextState, isDoFinal)
    }

    public func processFinalAAD() {
    let aadLen: Int64 = aadOperator.getLen()
    if (aadLen != 0)        {
            if (m_aadPos != 0)
            {
                photonPermutation(state);
                Bytes.xorTo(m_aadPos, m_aad, state);
                if (m_aadPos < BlockSize)
                {
                    state[m_aadPos] ^= 0x01; // ozs
                }
            }
            state[STATE_INBYTES - 1] ^= select(dataOperator.getLen() - (forEncryption ? 0 : MAC_SIZE) > 0,
                ((aadLen % BlockSize) == 0), (byte)3, (byte)4) {
        << LAST_THREE_BITS_OFFSET
    }
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    rhoohr(output, outOff, input, inOff, BlockSize)
    Bytes.xorTo(BlockSize, input, inOff, state)
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    rhoohr(output, outOff, input, inOff, BlockSize)
    Bytes.xorTo(BlockSize, output, outOff, state)
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    let len: Int64 = (if(dataOperator.getLen() - (forEncryption) { 0 } else { MAC_SIZE) })
    let bufferLen: Int64 = m_bufPos
    // - (forEncryption ? 0 : MAC_SIZE);
    let aadLen: Int64 = aadOperator.getLen()
    if (aadLen != 0 || len != 0) {
        input_empty = false
    }
    let c1: Int8 = select((aadLen != 0), ((len % BlockSize) == 0), (byte)5, (byte)6)
    if (len != 0)        {
            if (bufferLen != 0)
            {
                rhoohr(output, outOff, m_buf, 0, bufferLen);
                if (forEncryption)
                {
                    Bytes.xorTo(bufferLen, m_buf, state);
                }
                else
                {
                    Bytes.xorTo(bufferLen, output, outOff, state);
                }
                if (bufferLen < BlockSize) {
        state[bufferLen] ^= 0x01; // ozs
                }
            }
            state[STATE_INBYTES - 1] ^= c1 << LAST_THREE_BITS_OFFSET
    }
    else if (input_empty)        {
            state[STATE_INBYTES - 1] ^= 1 << LAST_THREE_BITS_OFFSET;
        }
    photonPermutation(state)
    Array::copyOf(state,  MAC_SIZE)
    }

    public func reset(clearMac: Bool) {
    super.reset(clearMac)
    input_empty = true
    Array::copyOf(K,  K.size)
    Array::copyOf(N,  N.size)
    }

    static public func photonPermutation(state: Array<Int8>) {
    int i, j, k
    let dq: Int64 = 3
    let dr: Int64 = 7
    let DSquare: Int64 = 64
    byte[][] state_2d = new byte[D][D]
    while (i < DSquare) {
        state_2d[i >>> dq][i & dr] = (byte)(((state[i >> 1] & 0xFF) >>> (4 * (i & 1))) & 0xf)
        i++
    }
    let ROUND: Int64 = 12
    for (round in 0..ROUND) {
        //AddKey
        while (i < D) {
            state_2d[i][0] ^= RC[i][round]
            i++
        }
        //SubCell
        //SubCell
        while (i < D) {
            while (j < D) {
                state_2d[i][j] = sbox[state_2d[i][j]]
                j++
            }
            i++
        }
        //ShiftRow
        //ShiftRow
        while (i < D) {
            Array::copyOf(state_2d[i],  D)
            Array::copyOf(state,  D - i)
            Array::copyOf(state,  i)
            i++
        }
        //MixColumn
        //MixColumn
        while (j < D) {
            while (i < D) {
                let sum: Int64 = 0
                while (k < D) {
                    let x: Int64 = MixColMatrix[i][k], b = state_2d[k][j]
                    sum ^= x * (b & 1)
                    sum ^= x * (b & 2)
                    sum ^= x * (b & 4)
                    sum ^= x * (b & 8)
                    k++
                }
                let t0: Int64 = sum >>> 4
                sum = (sum & 15) ^ t0 ^ (t0 << 1)
                let t1: Int64 = sum >>> 4
                sum = (sum & 15) ^ t1 ^ (t1 << 1)
                state[i] = (byte)sum
                i++
            }
            while (i < D) {
                state_2d[i][j] = state[i]
                i++
            }
            j++
        }
    }
    while (i < DSquare) {
        state[i >>> 1] = (byte)(((state_2d[i >>> dq][i & dr] & 0xf)) | ((state_2d[i >>> dq][(i + 1) & dr] & 0xf) << 4))
        i += 2
    }
    }

    public func select(condition1: Bool, condition2: Bool, option3: Int8, option4: Int8): Int8 {
    if (condition1 && condition2) {
        return 1
    }
    if (condition1) {
        return 2
    }
    if (condition2) {
        return option3
    }
    return option4
    }

    public func rhoohr(ciphertext: Array<Int8>, outOff: Int64, plaintext: Array<Int8>, inOff: Int64, DBlen_inbytes: Int64) {
    photonPermutation(state)
    let OuterState_part1_ROTR1: Array<Int8> = Array<Int8>(D)
    int i, loop_end = min(DBlen_inbytes, RATE_INBYTES_HALF)
    while (i < RATE_INBYTES_HALF - 1) {
        OuterState_part1_ROTR1[i] = (byte)(((state[i] & 0xFF) >>> 1) | ((state[(i + 1)] & 1) << 7))
        i++
    }
    OuterState_part1_ROTR1[RATE_INBYTES_HALF - 1] = (byte)(((state[i] & 0xFF) >>> 1) | ((state[0] & 1) << 7))
    Bytes.xor(loop_end, state, RATE_INBYTES_HALF, plaintext, inOff, ciphertext, outOff)
    Bytes.xor(DBlen_inbytes - loop_end, OuterState_part1_ROTR1, loop_end - RATE_INBYTES_HALF, plaintext,            inOff + loop_end, ciphertext, outOff + loop_end)
    }

}