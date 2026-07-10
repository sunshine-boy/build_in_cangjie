// AbstractKeyTransRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.AbstractKeyTransRecipient
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier

class AbstractKeyTransRecipient {

    public func isGOST(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isGOST(algorithmOID)
    }

}