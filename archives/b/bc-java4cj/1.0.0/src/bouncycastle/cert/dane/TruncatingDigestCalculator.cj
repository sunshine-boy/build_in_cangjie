// TruncatingDigestCalculator.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.TruncatingDigestCalculator
// 模块: bouncycastle::cert::dane

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use std::io

class TruncatingDigestCalculator {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return baseCalculator.getAlgorithmIdentifier()
    }

    public func getOutputStream(): OutputStream {
    return baseCalculator.getOutputStream()
    }

    public func getDigest(): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(length)
    let dig: Array<Int8> = baseCalculator.getDigest()
    Array::copyOf(dig,  rv.size)
    return rv
    }

}