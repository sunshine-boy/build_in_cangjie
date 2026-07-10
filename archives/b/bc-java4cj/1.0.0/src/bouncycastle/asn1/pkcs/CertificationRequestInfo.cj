// CertificationRequestInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.CertificationRequestInfo
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509Name
use std::collection

class CertificationRequestInfo {

    static public func getInstance(obj: Any): CertificationRequestInfo {
    if (obj instanceof CertificationRequestInfo)        {
            return (CertificationRequestInfo) {
        obj
    }
    else if (obj != null)        {
            return new CertificationRequestInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return subjectPKInfo
    }

    public func getAttributes(): ASN1Set {
    return attributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(version)
    v.append(subject)
    v.append(subjectPKInfo)
    if (attributes != null)        {
            v.append(new DERTaggedObject(false, 0, attributes)) {
    }
    return DERSequence(v)
    }

    static public func validateAttributes(attributes: ASN1Set) {
    if (attributes == null) {
        return
    }
    var en = attributes.getObjects()
    while (en.hasMoreElements()) {
        );            if (attr.getAttrType().equals(PKCSObjectIdentifiers.pkcs_9_at_challengePassword))            {
                if (attr.getAttrValues().size() != 1)
                {
                    throw new IllegalArgumentException("challengePassword attribute must have one value");
                }
            }
        )        {
            Attribute attr = Attribute.getInstance(en.nextElement(
    }
    }

}