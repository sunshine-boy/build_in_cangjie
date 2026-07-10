// ISAPDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.ISAPDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::engines::AsconPermutationFriend
use bouncycastle::util::Pack

class ISAPDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    // absorb
    absorb */        p.x0 ^= Pack.bigEndianToLong(input, inOff)
    p.p(12)
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    // absorb final input block
    block */        p.x0 ^= 0x80L << ((7 - m_bufPos) << 3)
    while (m_bufPos > 0)        {
            p.x0 ^= (m_buf[--m_bufPos] & 0xFFL) << ((7 - m_bufPos) << 3) {
    }
    // squeeze
    squeeze        for (int i = 0; i < 4; ++i)        {
            p.p(12);
            Pack.longToBigEndian(p.x0, output, outOff);
            outOff += 8;
        }
    }

    public func reset() {
    super.reset()
    // init state
    state */        p[-1255492011513352131L] = -8380609354527731710L, -5437372128236807582L, 4834782570098516968L, 3787428097924915520L
    }

}