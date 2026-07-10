// CertOrEncCert.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CertOrEncCert
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::EncryptedKey
use bouncycastle::asn1::crmf::EncryptedValue

class CertOrEncCert {

    static public func getInstance(o: Any): CertOrEncCert {
    if (o instanceof CertOrEncCert)        {
            return (CertOrEncCert) {
        o
    }
    if (o instanceof ASN1TaggedObject)        {
            return new CertOrEncCert(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func hasEncryptedCertificate(): Bool {
    return encryptedCert != null
    }

    public func getCertificate(): CMPCertificate {
    return certificate
    }

    public func getEncryptedCert(): EncryptedKey {
    return encryptedCert
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (certificate != null)        {
            return new DERTaggedObject(true, 0, certificate) {
    }
    return DERTaggedObject(true, 1, encryptedCert)
    }

}