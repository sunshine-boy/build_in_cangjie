// AttCertValidityPeriod.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AttCertValidityPeriod
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class AttCertValidityPeriod {

    static public func getInstance(obj: Any): AttCertValidityPeriod {
    if (obj instanceof AttCertValidityPeriod)        {
            return (AttCertValidityPeriod) {
        obj
    }
    else if (obj != null)        {
            return new AttCertValidityPeriod(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getNotBeforeTime(): ASN1GeneralizedTime {
    return notBeforeTime
    }

    public func getNotAfterTime(): ASN1GeneralizedTime {
    return notAfterTime
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(notBeforeTime, notAfterTime)
    }

}