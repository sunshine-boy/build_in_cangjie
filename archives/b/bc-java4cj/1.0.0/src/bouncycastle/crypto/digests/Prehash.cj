// Prehash.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Prehash
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::Digest
use bouncycastle::util::io::LimitedBuffer

class Prehash {

    static public func forDigest(digest: Digest): Prehash {
    return Prehash(digest)
    }

    public func getAlgorithmName(): String {
    return algorithmName
    }

    public func getDigestSize(): Int64 {
    return buf.limit()
    }

    public func update(in: Int8) {
    buf.write(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    try        {
            if (getDigestSize() != buf.size)
            {
                throw new IllegalStateException("Incorrect prehash size");
            }

            return buf.copyTo(out, outOff);
        }
    finally        {
            reset();
        }
    }

    public func reset() {
    buf.reset()
    }

}