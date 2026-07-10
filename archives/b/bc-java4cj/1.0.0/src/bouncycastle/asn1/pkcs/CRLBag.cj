// CRLBag.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.CRLBag
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class CRLBag {

    static public func getInstance(o: Any): CRLBag {
    if (o instanceof CRLBag)        {
            return (CRLBag) {
        o
    }
    else if (o != null)        {
            return new CRLBag(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCrlId(): ASN1ObjectIdentifier {
    return crlId
    }

    public func getCrlValue(): ASN1Encodable {
    return crlValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(crlId, new DERTaggedObject(0, crlValue))
    }

}