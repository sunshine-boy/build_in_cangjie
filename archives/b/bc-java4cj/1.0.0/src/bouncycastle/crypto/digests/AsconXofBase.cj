// AsconXofBase.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.AsconXofBase
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Xof

class AsconXofBase {

    public func update(in: Int8) {
    ensureNoAbsorbWhileSqueezing(m_squeezing)
    super.update(in)
    }

    public func doOutput(output: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    ensureSufficientOutputBuffer(output, outOff, outLen)
    // Use buffered output first
    t first */        int bytesOutput = 0
    if (bytesInBuffer != 0)        {
            int startPos = BlockSize - bytesInBuffer;
            int bytesToOutput = min(outLen, bytesInBuffer);
            System.arraycopy(buffer, startPos, output, outOff, bytesToOutput) {
        ;
            bytesInBuffer -= bytesToOutput;
            bytesOutput += bytesToOutput
    }
    let available: Int64 = outLen - bytesOutput
    // If we still need to output data
    t data */        if (available >= BlockSize)        {
            /* Output full blocks */
            int bytesToOutput = available - available % BlockSize;
            bytesOutput += hash(output, outOff + bytesOutput, bytesToOutput);
        }
    // If we need to output a partial buffer
    buffer */        if (bytesOutput < outLen)        {
            /* Access the next buffer's worth of data */
            hash(buffer, 0, BlockSize);

            /* Copy required length of data */
            int bytesToOutput = outLen - bytesOutput;
            Array::copyOf(buffer,  bytesToOutput);
            bytesInBuffer = buffer.size - bytesToOutput;
            bytesOutput += bytesToOutput;
        }

        /* return the length of data output */
        return bytesOutput
    }

    public func doFinal(output: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    let rlt: Int64 = doOutput(output, outOff, outLen)
    reset()
    return rlt
    }

    public func reset() {
    m_squeezing = false
    bytesInBuffer = 0
    super.reset()
    }

    public func padAndAbsorb() {
    if (!m_squeezing)        {
            m_squeezing = true;
            super.padAndAbsorb() {
    }
    else        {
            p.p(ASCON_PB_ROUNDS);
        }
    }

    public func ensureNoAbsorbWhileSqueezing(m_squeezing: Bool) {
    if (m_squeezing)        {
            throw new IllegalStateException("attempt to absorb while squeezing") {
    }
    }

}