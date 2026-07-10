// CertBag.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.CertBag
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class CertBag {

    static public func getInstance(o: Any): CertBag {
    if (o instanceof CertBag)        {
            return (CertBag) {
        o
    }
    else if (o != null)        {
            return new CertBag(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertId(): ASN1ObjectIdentifier {
    return certId
    }

    public func getCertValue(): ASN1Encodable {
    return certValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(certId, new DERTaggedObject(0, certValue))
    }

}