// ProofOfPossession.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.ProofOfPossession
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject

class ProofOfPossession {

    static public func getInstance(o: Any): ProofOfPossession {
    if (o == null || o instanceof ProofOfPossession)        {
            return (ProofOfPossession) {
        o
    }
    if (o instanceof ASN1TaggedObject)        {
            return new ProofOfPossession((ASN1TaggedObject)o) {
    }
    throw new IllegalArgumentException("Invalid object: " + o.type.getName())
    }

    public func getType(): Int64 {
    return tagNo
    }

    public func getObject(): ASN1Encodable {
    return obj
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(false, tagNo, obj)
    }

}