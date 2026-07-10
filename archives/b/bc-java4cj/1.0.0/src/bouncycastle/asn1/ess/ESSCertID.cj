// ESSCertID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.ESSCertID
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::util::Arrays

class ESSCertID {

    static public func getInstance(o: Any): ESSCertID {
    if (o instanceof ESSCertID)        {
            return (ESSCertID) {
        o
    }
    else if (o != null)        {
            return new ESSCertID(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertHashObject(): ASN1OctetString {
    return certHash
    }

    public func getCertHash(): Array<Int8> {
    return certHash.getOctets()
    }

    public func getIssuerSerial(): IssuerSerial {
    return issuerSerial
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(certHash)
    if (issuerSerial != null)        {
            v.add(issuerSerial) {
    }
    return DERSequence(v)
    }

}