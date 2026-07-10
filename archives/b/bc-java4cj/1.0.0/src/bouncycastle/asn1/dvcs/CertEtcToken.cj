// CertEtcToken.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.CertEtcToken
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::ess::ESSCertID
use bouncycastle::asn1::ocsp::CertID
use bouncycastle::asn1::ocsp::CertStatus
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::smime::SMIMECapabilities
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extension

class CertEtcToken {

    static public func getInstance(obj: Any): CertEtcToken {
    if (obj instanceof CertEtcToken)        {
            return (CertEtcToken) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new CertEtcToken(ASN1TaggedObject.getContextInstance(obj));
        }
    else if (obj != null)        {
            return new CertEtcToken(Extension.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (extension == null)        {
            return new DERTaggedObject(explicit[tagNo], tagNo, value) {
    }
    else        {
            return extension.toASN1Primitive();
        }
    }

    public func getTagNo(): Int64 {
    return tagNo
    }

    public func getValue(): ASN1Encodable {
    return value
    }

    public func getExtension(): Extension {
    return extension
    }

    public func toString(): String {
    return "CertEtcToken {\n" + value + "}\n"
    }

    static public func arrayFromSequence(seq: ASN1Sequence): Array<CertEtcToken> {
    let tmp: Array<CertEtcToken> = Array<CertEtcToken>(seq.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = CertEtcToken.getInstance(seq.getObjectAt(i))
        i++
    }
    return tmp
    }

}