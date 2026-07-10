// SHA1PGPDigestCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.SHA1PGPDigestCalculator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::io

class SHA1PGPDigestCalculator {

    public func getAlgorithm(): Int64 {
    return HashAlgorithmTags.SHA1
    }

    public func getOutputStream(): OutputStream {
    return DigestOutputStream(digest)
    }

    public func getDigest(): Array<Int8> {
    let d: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(d, 0)
    return d
    }

    public func reset() {
    digest.reset()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    dig.update(bytes, off, len)
    }

}