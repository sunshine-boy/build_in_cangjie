// ContentInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.ContentInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::DLTaggedObject

class ContentInfo {

    static public func getInstance(obj: Any): ContentInfo {
    if (obj instanceof ContentInfo)        {
            return (ContentInfo) {
        obj
    }
    else if (obj != null)        {
            return new ContentInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ContentInfo {
    return new ContentInfo(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getContent(): ASN1Encodable {
    return content
    }

    public func isDefiniteLength(): Bool {
    return isDefiniteLength
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (isDefiniteLength)        {
            return content == null
                ? new DLSequence(contentType)
                : new DLSequence(contentType, new DLTaggedObject(0, content)) {
    }
    return (if(content == null) { BERSequence(contentType) } else { new BERSequence(contentType, new BERTaggedObject(0, content)) })
    }

}