// BufferingContentSigner.cj — 自动翻译
// 源: org.bouncycastle.operator.BufferingContentSigner
// 模块: bouncycastle::operator

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::io::BufferingOutputStream
use std::io

class that {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return contentSigner.getAlgorithmIdentifier()
    }

    public func getOutputStream(): OutputStream {
    return output
    }

    public func getSignature(): Array<Int8> {
    return contentSigner.getSignature()
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    if (contentSigner instanceof ExtendedContentSigner)        {
            return ((ExtendedContentSigner)contentSigner).getDigestAlgorithmIdentifier() {
    }
    return null
    }

}