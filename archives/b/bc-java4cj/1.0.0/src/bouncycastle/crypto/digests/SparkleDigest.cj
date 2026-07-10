// SparkleDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SparkleDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::engines::SparkleEngine
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class SparkleDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    processBlock(input, inOff, SPARKLE_STEPS_SLIM)
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    // addition of constant M1 or M2 to the state
    he state        if (m_bufPos < BlockSize)        {
            state[(STATE_WORDS >> 1) - 1] ^= 1 << 24;

            // padding
            m_buf[m_bufPos++] = (byte)0x80;
            m_buf.fill(m_bufPos, BlockSize, (byte)0);
        }
    else        {
            state[(STATE_WORDS >> 1) - 1] ^= 1 << 25;
        }
    processBlock(m_buf, 0, SPARKLE_STEPS_BIG)
    Pack.intToLittleEndian(state, 0, RATE_WORDS, output, outOff)
    if (STATE_WORDS == 16)        {
            SparkleEngine.sparkle_opt16(Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
            Pack.intToLittleEndian(state, 0, RATE_WORDS, output, outOff + 16);
            SparkleEngine.sparkle_opt16(Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
            Pack.intToLittleEndian(state, 0, RATE_WORDS, output, outOff + 32) {
    }
    else        {
            SparkleEngine.sparkle_opt12(Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
            Pack.intToLittleEndian(state, 0, RATE_WORDS, output, outOff + 16);
        }
    }

    public func reset() {
    super.reset()
    state.fill(0)
    }

    public func processBlock(buf: Array<Int8>, off: Int64, steps: Int64) {
    let t0: Int64 = Pack.littleEndianToInt(buf, off)
    let t1: Int64 = Pack.littleEndianToInt(buf, off + 4)
    let t2: Int64 = Pack.littleEndianToInt(buf, off + 8)
    let t3: Int64 = Pack.littleEndianToInt(buf, off + 12)
    // addition of a buffer block to the state
    the state        int tx = ELL(t0 ^ t2)
    let ty: Int64 = ELL(t1 ^ t3)
    state[0] ^= t0 ^ ty
    state[1] ^= t1 ^ tx
    state[2] ^= t2 ^ ty
    state[3] ^= t3 ^ tx
    state[4] ^= ty
    state[5] ^= tx
    if (STATE_WORDS == 16)        {
            state[6] ^= ty;
            state[7] ^= tx;
            SparkleEngine.sparkle_opt16(Friend.INSTANCE, state, steps) {
    }
    else        {
            SparkleEngine.sparkle_opt12(Friend.INSTANCE, state, steps);
        }
    }

    static public func ELL(x: Int64): Int64 {
    return Integers.rotateRight(x, 16) ^ (x & 0xFFFF)
    }

}