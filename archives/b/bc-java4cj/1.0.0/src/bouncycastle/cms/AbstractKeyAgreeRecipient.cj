// AbstractKeyAgreeRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.AbstractKeyAgreeRecipient
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier

class AbstractKeyAgreeRecipient {

    public func isEC(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isEC(algorithmOID)
    }

    public func isMQV(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isMQV(algorithmOID)
    }

    public func isRFC2631(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isRFC2631(algorithmOID)
    }

    public func isGOST(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isGOST(algorithmOID)
    }

}