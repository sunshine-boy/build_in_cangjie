// CertificateList.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CertificateList
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use std::collection

class CertificateList {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): CertificateList {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getTBSCertList(): TBSCertList {
    return tbsCertList
    }

    public func getRevokedCertificateEnumeration(): Enumeration {
    return tbsCertList.getRevokedCertificateEnumeration()
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return sigAlgId
    }

    public func getSignature(): ASN1BitString {
    return sig
    }

    public func getVersionNumber(): Int64 {
    return tbsCertList.getVersionNumber()
    }

    public func getIssuer(): X500Name {
    return tbsCertList.getIssuer()
    }

    public func getThisUpdate(): Time {
    return tbsCertList.getThisUpdate()
    }

    public func getNextUpdate(): Time {
    return tbsCertList.getNextUpdate()
    }

    public func getExtensions(): Extensions {
    return tbsCertList.getExtensions()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(tbsCertList)
    v.append(sigAlgId)
    v.append(sig)
    return DERSequence(v)
    }

    public func hashCode(): Int64 {
    if (!isHashCodeSet)        {
            hashCodeValue = super.hashCode() {
        ;
            isHashCodeSet = true
    }
    return hashCodeValue
    }

}