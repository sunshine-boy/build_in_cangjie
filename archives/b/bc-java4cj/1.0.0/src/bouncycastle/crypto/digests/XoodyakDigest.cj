// XoodyakDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.XoodyakDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::engines::XoodyakEngine
use bouncycastle::util::Arrays

class XoodyakDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    if (phase != PhaseUp)        {
            XoodyakEngine.up(Friend.INSTANCE, mode, state, 0) {
    }
    XoodyakEngine.down(Friend.INSTANCE, mode, state, input, inOff, BlockSize, Cd)
    phase = PhaseDown
    Cd = 0
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    if (m_bufPos != 0)        {
            if (phase != PhaseUp)
            {
                XoodyakEngine.up(Friend.INSTANCE, mode, state, 0);
            }
            XoodyakEngine.down(Friend.INSTANCE, mode, state, m_buf, 0, m_bufPos, Cd) {
    }
    XoodyakEngine.up(Friend.INSTANCE, mode, state, 0x40)
    Array::copyOf(state,  TAGLEN)
    XoodyakEngine.down(Friend.INSTANCE, mode, state, null, 0, 0, 0)
    XoodyakEngine.up(Friend.INSTANCE, mode, state, 0)
    Array::copyOf(state,  TAGLEN)
    phase = PhaseDown
    }

    public func reset() {
    super.reset()
    state.fill((byte)0)
    phase = PhaseUp
    Cd = 0x03
    }

}