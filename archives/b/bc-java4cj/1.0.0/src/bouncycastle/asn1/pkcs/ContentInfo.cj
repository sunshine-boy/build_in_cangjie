// ContentInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.ContentInfo
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DLSequence
use std::collection

class ContentInfo {

    static public func getInstance(obj: Any): ContentInfo {
    if (obj instanceof ContentInfo)        {
            return (ContentInfo) {
        obj
    }
    if (obj != null)        {
            return new ContentInfo(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getContent(): ASN1Encodable {
    return content
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(contentType)
    if (content != null)        {
            v.append(new BERTaggedObject(true, 0, content)) {
    }
    if (isBer)        {
            return new BERSequence(v) {
    }
    else        {
            return new DLSequence(v);
        }
    }

}