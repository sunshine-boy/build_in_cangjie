// SHA1PGPDigestCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.SHA1PGPDigestCalculator
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Exceptions
use std::io
use std::security

class SHA1PGPDigestCalculator {

    public func getAlgorithm(): Int64 {
    return HashAlgorithmTags.SHA1
    }

    public func getOutputStream(): OutputStream {
    return OutputStreamFactory.createStream(digest)
    }

    public func getDigest(): Array<Int8> {
    return digest.digest()
    }

    public func reset() {
    digest.reset()
    }

}