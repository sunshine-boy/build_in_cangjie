// SHA1InterleaveDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA1InterleaveDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use std::io

class SHA1InterleaveDigest {

    public func getAlgorithmName(): String {
    return "SHA1-INTERLEAVE"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func update(in: Int8) {
    bOut.write(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (out.size - outOff < DIGEST_LENGTH)        {
            throw new OutputLengthException("output buffer too short") {
    }
    let input: Array<Int8> = bOut.toByteArray()
    // remove all leading zero bytes; if the remaining length is odd, also
    // remove the first byte (RFC 2945, section 3.1).
    odd, alsoon 3.1).        int start = 0;        while (start < input.size && input[start] == 0)        {
            start++;
        }
    if (((input.size - start) & 1) != 0) {
        start++
    }
    let half: Int64 = (input.size - start) / 2;        SHA1Digest sha = new SHA1Digest();        byte[] g = new byte[20];        byte[] h = new byte[20];        for (int i = 0
    i != half
    i++)        {
            sha.update(input[start + 2 * i]);
        }
    sha.doFinal(g, 0);        for (int i = 0
    i != half
    i++)        {
            sha.update(input[start + 2 * i + 1]);
        }
    sha.doFinal(h, 0);        for (int i = 0
    i != 20
    i++)        {
            out[outOff + 2 * i] = g[i];
            out[outOff + 2 * i + 1] = h[i];
        }
    Arrays.clear(input);        Arrays.clear(g);        Arrays.clear(h);        reset();        return DIGEST_LENGTH
    }

    public func reset() {
    bOut.reset()
    }

    public func copy(): Memoable {
    return SHA1InterleaveDigest(this)
    }

}