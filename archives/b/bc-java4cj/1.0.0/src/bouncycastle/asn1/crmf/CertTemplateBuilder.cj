// CertTemplateBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.CertTemplateBuilder
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509Extensions

class CertTemplateBuilder {

    public func setVersion(ver: Int64): CertTemplateBuilder {
    version = ver
    return this
    }

    public func setSerialNumber(ser: ASN1Integer): CertTemplateBuilder {
    serialNumber = ser
    return this
    }

    public func setSigningAlg(aid: AlgorithmIdentifier): CertTemplateBuilder {
    signingAlg = aid
    return this
    }

    public func setIssuer(name: X500Name): CertTemplateBuilder {
    issuer = name
    return this
    }

    public func setValidity(v: OptionalValidity): CertTemplateBuilder {
    validity = v
    return this
    }

    public func setSubject(name: X500Name): CertTemplateBuilder {
    subject = name
    return this
    }

    public func setPublicKey(spki: SubjectPublicKeyInfo): CertTemplateBuilder {
    publicKey = spki
    return this
    }

    public func setIssuerUID(uid: DERBitString): CertTemplateBuilder {
    issuerUID = uid
    return this
    }

    public func setSubjectUID(uid: DERBitString): CertTemplateBuilder {
    subjectUID = uid
    return this
    }

    public func setExtensions(extens: X509Extensions): CertTemplateBuilder {
    return setExtensions(Extensions.getInstance(extens))
    }

    public func build(): CertTemplate {
    let v: ASN1EncodableVector = ASN1EncodableVector(10)
    addOptional(v, 0, false, version)
    addOptional(v, 1, false, serialNumber)
    addOptional(v, 2, false, signingAlg)
    addOptional(v, 3, true, issuer)
    // CHOICE
    addOptional(v, 4, false, validity)
    addOptional(v, 5, true, subject)
    // CHOICE
    addOptional(v, 6, false, publicKey)
    addOptional(v, 7, false, issuerUID)
    addOptional(v, 8, false, subjectUID)
    addOptional(v, 9, false, extensions)
    return CertTemplate.getInstance(new DERSequence(v))
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, isExplicit: Bool, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(isExplicit, tagNo, obj)) {
    }
    }

}