// OtherCertID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.OtherCertID
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::IssuerSerial

class OtherCertID {

    static public func getInstance(o: Any): OtherCertID {
    if (o instanceof OtherCertID)        {
            return (OtherCertID) {
        o
    }
    else if (o != null)        {
            return new OtherCertID(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getAlgorithmHash(): AlgorithmIdentifier {
    if (otherCertHash.toASN1Primitive() instanceof ASN1OctetString)        {
            // SHA-1
            return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1) {
    }
    else        {
            return DigestInfo.getInstance(otherCertHash).getAlgorithmId();
        }
    }

    public func getCertHash(): Array<Int8> {
    if (otherCertHash.toASN1Primitive() instanceof ASN1OctetString)        {
            // SHA-1
            return ((ASN1OctetString)otherCertHash.toASN1Primitive()).getOctets() {
    }
    else        {
            return DigestInfo.getInstance(otherCertHash).getDigest();
        }
    }

    public func getIssuerSerial(): IssuerSerial {
    return issuerSerial
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(otherCertHash)
    if (issuerSerial != null)        {
            v.add(issuerSerial) {
    }
    return DERSequence(v)
    }

}