// DVCSMessage.cj — 自动翻译
// 源: org.bouncycastle.dvcs.DVCSMessage
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::ContentInfo

class DVCSMessage {

    public func getContentType(): ASN1ObjectIdentifier {
    return contentInfo.getContentType()
    }

}