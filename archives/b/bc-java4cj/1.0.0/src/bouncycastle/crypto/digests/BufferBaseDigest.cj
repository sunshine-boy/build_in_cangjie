// BufferBaseDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.BufferBaseDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::util::Arrays

class BufferBaseDigest {

    public func update(input: Int8) {
    if (m_bufPos == BlockSize)            {
                processBytes(m_buf, 0) {
        ;
                m_bufPos = 0
    }
    m_buf[m_bufPos++] = input
    }

    public func isLengthWithinAvailableSpace(len: Int64, available: Int64): Bool {
    return len <= available
    }

    public func isLengthExceedingBlockSize(len: Int64, size: Int64): Bool {
    return len > size
    }

    public func getAlgorithmName(): String {
    return algorithmName
    }

    public func getDigestSize(): Int64 {
    return DigestSize
    }

    public func getByteLength(): Int64 {
    return BlockSize
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    ensureSufficientOutputBuffer(output, outOff)
    finish(output, outOff)
    reset()
    return DigestSize
    }

    public func reset() {
    Arrays.clear(m_buf)
    m_bufPos = 0
    }

    public func ensureSufficientInputBuffer(input: Array<Int8>, inOff: Int64, len: Int64) {
    if (inOff + len > input.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    }

    public func ensureSufficientOutputBuffer(output: Array<Int8>, outOff: Int64) {
    if (DigestSize + outOff > output.size)        {
            throw new OutputLengthException("output buffer is too short") {
    }
    }

}