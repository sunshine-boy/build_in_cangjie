// SparkleEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SparkleEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::digests::SparkleDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class SparkleEngine {

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    Pack.littleEndianToInt(key, 0, k)
    Pack.littleEndianToInt(iv, 0, npub)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD2(nextState)
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    if (encrypted || m_bufPos > 0)        {
            // Encryption of Last Block
            // addition of ant M2 or M3 to the state
            state[STATE_WORDS - 1] ^= ((m_bufPos < IV_SIZE) ? _M2 : _M3);
            // combined Rho and rate-whitening (incl. padding)
            // Rho and rate-whitening for the encryption of the last plaintext block. Since
            // this last block may require padding, it is always copied to a buffer.
            int[] buffer = new int[RATE_WORDS];
            for (int i = 0; i < m_bufPos; ++i)
            {
                buffer[i >>> 2] |= (m_buf[i] & 0xFF) << ((i & 3) << 3);
            }
            if (m_bufPos < IV_SIZE)
            {
                if (!forEncryption)
                {
                    int tmp = (m_bufPos & 3) << 3;
                    buffer[m_bufPos >>> 2] |= (state[m_bufPos >>> 2] >>> tmp) << tmp;
                    tmp = (m_bufPos >>> 2) + 1;
                    Array::copyOf(state,  RATE_WORDS - tmp);
                }
                buffer[m_bufPos >>> 2] ^= 0x80 << ((m_bufPos & 3) << 3);
            }
            for (int i = 0; i < RATE_WORDS / 2; ++i)
            {
                int j = i + RATE_WORDS / 2;

                int s_i = state[i];
                int s_j = state[j];
                if (forEncryption)
                {
                    state[i] = s_j ^ buffer[i] ^ state[RATE_WORDS + i];
                    state[j] = s_i ^ s_j ^ buffer[j] ^ state[RATE_WORDS + (j & CAP_MASK)];
                }
                else
                {
                    state[i] = s_i ^ s_j ^ buffer[i] ^ state[RATE_WORDS + i];
                    state[j] = s_i ^ buffer[j] ^ state[RATE_WORDS + (j & CAP_MASK)];
                }
                buffer[i] ^= s_i;
                buffer[j] ^= s_j;
            }
            for (int i = 0; i < m_bufPos; ++i)
            {
                output[outOff++] = (byte)(buffer[i >>> 2] >>> ((i & 3) << 3));
            }
            // execute SPARKLE with big number of steps
            sparkle_opt(state, SPARKLE_STEPS_BIG) {
    }
    // add key to the capacity-part of the state
    he state        for (int i = 0; i < KEY_WORDS; i++)        {
            state[RATE_WORDS + i] ^= k[i];
        }
    Pack.intToLittleEndian(state, RATE_WORDS, TAG_WORDS, mac, 0)
    }

    public func processBufferAAD(buffer: Array<Int8>, bufOff: Int64) {
    for (i in 0..RATE_WORDS / 2) {
        let j: Int64 = i + (RATE_WORDS / 2)
        let s_i: Int64 = state[i]
        let s_j: Int64 = state[j]
        let d_i: Int64 = Pack.littleEndianToInt(buffer, bufOff + (i * 4))
        let d_j: Int64 = Pack.littleEndianToInt(buffer, bufOff + (j * 4))
        state[i] = s_j ^ d_i ^ state[RATE_WORDS + i]
        state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)]
    }
    sparkle_opt(state, SPARKLE_STEPS_SLIM)
    }

    public func processBufferDecrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    for (i in 0..RATE_WORDS / 2) {
        let j: Int64 = i + (RATE_WORDS / 2)
        let s_i: Int64 = state[i]
        let s_j: Int64 = state[j]
        let d_i: Int64 = Pack.littleEndianToInt(buffer, bufOff + (i * 4))
        let d_j: Int64 = Pack.littleEndianToInt(buffer, bufOff + (j * 4))
        state[i] = s_i ^ s_j ^ d_i ^ state[RATE_WORDS + i]
        state[j] = s_i ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)]
        Pack.intToLittleEndian(d_i ^ s_i, output, outOff + (i * 4))
        Pack.intToLittleEndian(d_j ^ s_j, output, outOff + (j * 4))
    }
    sparkle_opt(state, SPARKLE_STEPS_SLIM)
    encrypted = true
    }

    public func processBufferEncrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    for (i in 0..RATE_WORDS / 2) {
        let j: Int64 = i + (RATE_WORDS / 2)
        let s_i: Int64 = state[i]
        let s_j: Int64 = state[j]
        let d_i: Int64 = Pack.littleEndianToInt(buffer, bufOff + (i * 4))
        let d_j: Int64 = Pack.littleEndianToInt(buffer, bufOff + (j * 4))
        state[i] = s_j ^ d_i ^ state[RATE_WORDS + i]
        state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)]
        Pack.intToLittleEndian(d_i ^ s_i, output, outOff + (i * 4))
        Pack.intToLittleEndian(d_j ^ s_j, output, outOff + (j * 4))
    }
    sparkle_opt(state, SPARKLE_STEPS_SLIM)
    encrypted = true
    }

    public func processFinalAAD() {
    // addition of constant A0 or A1 to the state
    he state        if (m_aadPos < BlockSize)        {
            state[STATE_WORDS - 1] ^= _A0;

            // padding
            m_aad[m_aadPos++] = (byte)0x80;
            m_aad.fill(m_aadPos, BlockSize, (byte)0);
        }
    else        {
            state[STATE_WORDS - 1] ^= _A1;
        }
    for (i in 0..RATE_WORDS / 2) {
        let j: Int64 = i + (RATE_WORDS / 2)
        let s_i: Int64 = state[i]
        let s_j: Int64 = state[j]
        let d_i: Int64 = Pack.littleEndianToInt(m_aad, i * 4)
        let d_j: Int64 = Pack.littleEndianToInt(m_aad, j * 4)
        state[i] = s_j ^ d_i ^ state[RATE_WORDS + i]
        state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)]
    }
    sparkle_opt(state, SPARKLE_STEPS_BIG)
    }

    public func reset(clearMac: Bool) {
    encrypted = false
    // The Initialize function loads nonce and key into the state and executes the
    // SPARKLE permutation with the big number of steps.
    // load nonce into the rate-part of the state
    utes thef steps.he state        Array::copyOf(npub,  RATE_WORDS)
    // load key into the capacity-part of the sate
    the sate        Array::copyOf(k,  KEY_WORDS)
    sparkle_opt(state, SPARKLE_STEPS_BIG)
    super.reset(clearMac)
    }

    static public func ELL(x: Int64): Int64 {
    return Integers.rotateRight(x, 16) ^ (x & 0xFFFF)
    }

    static public func sparkle_opt(state: Array<Int64>, steps: Int64) {
    match (state.size)        {
        case 8:
            sparkle_opt8(state, steps);
            break;
        case 12:
            sparkle_opt12(state, steps);
            break;
        case 16:
            sparkle_opt16(state, steps);
            break;
        default:
            throw new IllegalStateException() {
    }
    }

    static public func sparkle_opt12(friend: SparkleDigest.Friend, state: Array<Int64>, steps: Int64) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by SparkleDigest") {
    }
    sparkle_opt12(state, steps)
    }

    static public func sparkle_opt16(friend: SparkleDigest.Friend, state: Array<Int64>, steps: Int64) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by SparkleDigest") {
    }
    sparkle_opt16(state, steps)
    }

}