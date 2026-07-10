// AsconBaseDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconBaseDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::AsconPermutationFriend

class AsconBaseDigest {

    public func processBytes(input: Array<Int8>, inOff: Int64) {
    p.x0 ^= loadBytes(input, inOff)
    p.p(ASCON_PB_ROUNDS)
    }

    public func finish(output: Array<Int8>, outOff: Int64) {
    padAndAbsorb()
    // squeeze full output blocks
    blocks */        squeeze(output, outOff, DigestSize)
    }

    public func padAndAbsorb() {
    p.x0 ^= loadBytes(m_buf, 0, m_bufPos) ^ pad(m_bufPos)
    p.p(12)
    }

    public func squeeze(output: Array<Int8>, outOff: Int64, len: Int64) {
    // squeeze full output blocks
    blocks */        while (len > BlockSize)        {
            setBytes(p.x0, output, outOff);
            p.p(ASCON_PB_ROUNDS);
            outOff += BlockSize;
            len -= BlockSize;
        }
    // squeeze final output block
    block */        setBytes(p.x0, output, outOff, len)
    }

    public func hash(output: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    ensureSufficientOutputBuffer(output, outOff, outLen)
    padAndAbsorb()
    // squeeze full output blocks
    blocks */        squeeze(output, outOff, outLen)
    return outLen
    }

    public func ensureSufficientOutputBuffer(output: Array<Int8>, outOff: Int64, len: Int64) {
    if (outOff + len > output.size)        {
            throw new OutputLengthException("output buffer is too short") {
    }
    }

}