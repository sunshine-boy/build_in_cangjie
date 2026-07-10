// POPOPrivKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.POPOPrivKey
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::EnvelopedData

class POPOPrivKey {

    static public func getInstance(obj: Any): POPOPrivKey {
    if (obj instanceof POPOPrivKey)        {
            return (POPOPrivKey) {
        obj
    }
    if (obj != null)        {
            return new POPOPrivKey(ASN1TaggedObject.getInstance(obj)) {
    }
    return null
    }

    public func getType(): Int64 {
    return tagNo
    }

    public func getValue(): ASN1Encodable {
    return obj
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(false, tagNo, obj)
    }

}