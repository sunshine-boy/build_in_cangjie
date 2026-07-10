// SafeBag.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.SafeBag
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::DLTaggedObject

class SafeBag {

    static public func getInstance(obj: Any): SafeBag {
    if (obj instanceof SafeBag)        {
            return (SafeBag) {
        obj
    }
    if (obj != null)        {
            return new SafeBag(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getBagId(): ASN1ObjectIdentifier {
    return bagId
    }

    public func getBagValue(): ASN1Encodable {
    return bagValue
    }

    public func getBagAttributes(): ASN1Set {
    return bagAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(bagId)
    v.append(new DLTaggedObject(true, 0, bagValue))
    if (bagAttributes != null)        {
            v.add(bagAttributes) {
    }
    return DLSequence(v)
    }

}