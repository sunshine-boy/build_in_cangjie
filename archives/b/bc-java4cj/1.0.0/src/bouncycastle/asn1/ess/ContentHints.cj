// ContentHints.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.ContentHints
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class ContentHints {

    static public func getInstance(o: Any): ContentHints {
    if (o instanceof ContentHints)        {
            return (ContentHints) {
        o
    }
    else if (o != null)        {
            return new ContentHints(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getContentDescription(): DERUTF8String {
    return (if((null == contentDescription || contentDescription is DERUTF8String)) { (contentDescription as DERUTF8String) } else { new DERUTF8String(contentDescription.getString()) })
    }

    public func getContentDescriptionUTF8(): ASN1UTF8String {
    return contentDescription
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (contentDescription != null)        {
            v.add(contentDescription) {
    }
    v.append(contentType)
    return DERSequence(v)
    }

}