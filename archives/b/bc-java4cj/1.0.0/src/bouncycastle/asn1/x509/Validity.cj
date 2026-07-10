// Validity.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Validity
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class Validity {

    static public func getInstance(obj: Any): Validity {
    if (obj instanceof Validity)        {
            return (Validity) {
        obj
    }
    else if (obj != null)        {
            return new Validity(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getNotBefore(): Time {
    return notBefore
    }

    public func getNotAfter(): Time {
    return notAfter
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(notBefore, notAfter)
    }

}