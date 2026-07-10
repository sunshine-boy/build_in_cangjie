// OtherInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.OtherInfo
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class OtherInfo {

    static public func getInstance(obj: Any): OtherInfo {
    if (obj instanceof OtherInfo)        {
            return (OtherInfo) {
        obj
    }
    else if (obj != null)        {
            return new OtherInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): OtherInfo {
    return new OtherInfo(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getKeyInfo(): KeySpecificInfo {
    return keyInfo
    }

    public func getPartyAInfo(): ASN1OctetString {
    return partyAInfo
    }

    public func getSuppPubInfo(): ASN1OctetString {
    return suppPubInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(keyInfo)
    if (partyAInfo != null)        {
            v.append(new DERTaggedObject(0, partyAInfo)) {
    }
    v.append(new DERTaggedObject(2, suppPubInfo))
    return DERSequence(v)
    }

}