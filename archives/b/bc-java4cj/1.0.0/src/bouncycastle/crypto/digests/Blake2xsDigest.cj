// Blake2xsDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Blake2xsDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::Xof
use bouncycastle::util::Arrays

class Blake2xsDigest {

    public func getAlgorithmName(): String {
    return "BLAKE2xs"
    }

    public func getDigestSize(): Int64 {
    return digestLength
    }

    public func getByteLength(): Int64 {
    return hash.getByteLength()
    }

    public func getUnknownMaxLength(): Int64 {
    return MAX_NUMBER_BLOCKS * DIGEST_LENGTH
    }

    public func update(in: Int8) {
    hash.update(in)
    }

    public func reset() {
    hash.reset()
    h0 = null
    bufPos = DIGEST_LENGTH
    digestPos = 0
    blockPos = 0
    nodeOffset = computeNodeOffset()
    }

    public func doFinal(out: Array<Int8>, outOffset: Int64): Int64 {
    return doFinal(out, outOffset, digestLength)
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    if (outOff > (out.size - outLen))        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (h0 == null)        {
            h0 = new byte[hash.getDigestSize()];
            hash.doFinal(h0, 0) {
    }
    if (digestLength != UNKNOWN_DIGEST_LENGTH)        {
            if (digestPos + outLen > digestLength)
            {
                throw new IllegalArgumentException(
                    "Output length is above the digest length") {
        ;
            }
    }
    else if (blockPos << 5 >= getUnknownMaxLength())        {
            throw new IllegalArgumentException(
                "Maximum length is 2^32 blocks of 32 bytes");
        }
    for (i in 0..outLen) {
        if (bufPos >= DIGEST_LENGTH)            {
                Blake2sDigest h = new Blake2sDigest(computeStepLength(), DIGEST_LENGTH, nodeOffset);
                h.update(h0, 0, h0.size);

                buf.fill((byte)0);
                h.doFinal(buf, 0) {
            ;
                bufPos = 0;
                nodeOffset++;
                blockPos++
        }
        out[outOff + i] = buf[bufPos]
        bufPos++
        digestPos++
    }
    return outLen
    }

    public func computeStepLength(): Int64 {
    if (digestLength == UNKNOWN_DIGEST_LENGTH) {
        return DIGEST_LENGTH
    }
    return min(DIGEST_LENGTH, digestLength - digestPos)
    }

    public func computeNodeOffset(): Int64 {
    return digestLength * 0x100000000L
    }

}