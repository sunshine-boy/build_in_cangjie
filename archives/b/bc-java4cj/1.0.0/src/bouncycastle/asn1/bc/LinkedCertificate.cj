// LinkedCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.LinkedCertificate
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames

class LinkedCertificate {

    static public func getInstance(o: Any): LinkedCertificate {
    if (o instanceof LinkedCertificate)        {
            return (LinkedCertificate) {
        o
    }
    else if (o != null)        {
            return new LinkedCertificate(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getDigest(): DigestInfo {
    return digest
    }

    public func getCertLocation(): GeneralName {
    return certLocation
    }

    public func getCertIssuer(): X500Name {
    return certIssuer
    }

    public func getCACerts(): GeneralNames {
    return cACerts
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(digest)
    v.append(certLocation)
    if (certIssuer != null)        {
            v.append(new DERTaggedObject(true, 0, certIssuer)) {
        ; // CHOICE
    }
    if (cACerts != null)        {
            v.append(new DERTaggedObject(false, 1, cACerts)) {
    }
    return DERSequence(v)
    }

}