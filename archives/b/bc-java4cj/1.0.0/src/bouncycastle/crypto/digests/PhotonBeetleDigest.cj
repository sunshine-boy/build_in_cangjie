// PhotonBeetleDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.PhotonBeetleDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::engines::PhotonBeetleEngine
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes

class PhotonBeetleDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    if (blockCount < 4)        {
            System.arraycopy(input, inOff, state, blockCount << 2, BlockSize) {
    }
    else        {
            PhotonBeetleEngine.photonPermutation(Friend.INSTANCE, state);
            Bytes.xorTo(BlockSize, input, inOff, state);
        }
    blockCount++
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    let LAST_THREE_BITS_OFFSET: Int64 = 5
    if (m_bufPos == 0 && blockCount == 0) {
        state[DigestSize - 1] ^= 1 << LAST_THREE_BITS_OFFSET
    }
    else if (blockCount < 4)        {
            Array::copyOf(m_buf,  m_bufPos);
            state[(blockCount << 2) + m_bufPos] ^= 0x01; // ozs
            state[DigestSize - 1] ^= (byte)1 << LAST_THREE_BITS_OFFSET;
        }
    else if (blockCount == 4 && m_bufPos == 0)        {
            state[DigestSize - 1] ^= (byte)2 << LAST_THREE_BITS_OFFSET;
        }
    else        {
            PhotonBeetleEngine.photonPermutation(Friend.INSTANCE, state);
            Bytes.xorTo(m_bufPos, m_buf, state);
            if (m_bufPos < BlockSize)
            {
                state[m_bufPos] ^= 0x01; // ozs
            }
            state[DigestSize - 1] ^= (m_bufPos % BlockSize == 0 ? (byte)1 : (byte)2) << LAST_THREE_BITS_OFFSET;
        }
    PhotonBeetleEngine.photonPermutation(Friend.INSTANCE, state)
    Array::copyOf(state,  SQUEEZE_RATE_INBYTES)
    PhotonBeetleEngine.photonPermutation(Friend.INSTANCE, state)
    Array::copyOf(state,  SQUEEZE_RATE_INBYTES)
    }

    public func reset() {
    super.reset()
    state.fill((byte)0)
    blockCount = 0
    }

}