// CertStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.CertStatus
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject

class CertStatus {

    static public func getInstance(obj: Any): CertStatus {
    if (obj == null || obj instanceof CertStatus)        {
            return (CertStatus) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new CertStatus((ASN1TaggedObject)obj);
        }
    throw new IllegalArgumentException("unknown object in factory: " + obj.type.getName())
    }

    public func getTagNo(): Int64 {
    return tagNo
    }

    public func getStatus(): ASN1Encodable {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(false, tagNo, value)
    }

}