// CertifiedKeyPair.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertifiedKeyPair
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::EncryptedKey
use bouncycastle::asn1::crmf::EncryptedValue
use bouncycastle::asn1::crmf::PKIPublicationInfo

class CertifiedKeyPair {

    static public func getInstance(o: Any): CertifiedKeyPair {
    if (o instanceof CertifiedKeyPair)        {
            return (CertifiedKeyPair) {
        o
    }
    if (o != null)        {
            return new CertifiedKeyPair(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCertOrEncCert(): CertOrEncCert {
    return certOrEncCert
    }

    public func getPrivateKey(): EncryptedKey {
    return privateKey
    }

    public func getPublicationInfo(): PKIPublicationInfo {
    return publicationInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(certOrEncCert)
    if (privateKey != null)        {
            v.append(new DERTaggedObject(true, 0, privateKey)) {
    }
    if (publicationInfo != null)        {
            v.append(new DERTaggedObject(true, 1, publicationInfo)) {
    }
    return DERSequence(v)
    }

}