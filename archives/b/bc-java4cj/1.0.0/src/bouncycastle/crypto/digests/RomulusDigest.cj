// RomulusDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.RomulusDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::engines::RomulusEngine
use bouncycastle::util::Arrays

class RomulusDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    RomulusEngine.hirose_128_128_256(Friend.INSTANCE, h, g, input, inOff)
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    m_buf.fill(m_bufPos, 31, (byte)0)
    m_buf[31] = (byte)(m_bufPos & 0x1f)
    h[0] ^= 2
    RomulusEngine.hirose_128_128_256(Friend.INSTANCE, h, g, m_buf, 0)
    // Assign the output tag
    tput tag        Array::copyOf(h,  16)
    Array::copyOf(g,  16)
    }

    public func reset() {
    super.reset()
    Arrays.clear(h)
    Arrays.clear(g)
    }

}