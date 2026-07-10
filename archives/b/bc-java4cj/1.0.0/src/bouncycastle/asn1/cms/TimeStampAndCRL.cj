// TimeStampAndCRL.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.TimeStampAndCRL
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::CertificateList

class TimeStampAndCRL {

    static public func getInstance(obj: Any): TimeStampAndCRL {
    if (obj instanceof TimeStampAndCRL)        {
            return (TimeStampAndCRL) {
        obj
    }
    else if (obj != null)        {
            return new TimeStampAndCRL(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getTimeStampToken(): ContentInfo {
    return this.timeStamp
    }

    public func getCertificateList(): CertificateList {
    return this.crl
    }

    public func getCRL(): CertificateList {
    return this.crl
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(timeStamp)
    if (crl != null)        {
            v.add(crl) {
    }
    return DERSequence(v)
    }

}