// OcspIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OcspIdentifier
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::ocsp::ResponderID

class OcspIdentifier {

    static public func getInstance(obj: Any): OcspIdentifier {
    if (obj instanceof OcspIdentifier)        {
            return (OcspIdentifier) {
        obj
    }
    else if (obj != null)        {
            return new OcspIdentifier(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getOcspResponderID(): ResponderID {
    return this.ocspResponderID
    }

    public func getProducedAt(): ASN1GeneralizedTime {
    return this.producedAt
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(ocspResponderID, producedAt)
    }

}