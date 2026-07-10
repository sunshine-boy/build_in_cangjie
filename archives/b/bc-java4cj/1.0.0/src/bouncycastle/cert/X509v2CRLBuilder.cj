// X509v2CRLBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509v2CRLBuilder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::V2TBSCertListGenerator
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::operator::ContentSigner
use std::collection
use std::math

class to {

    public func setNextUpdate(date: Date): X509v2CRLBuilder {
    return this.setNextUpdate(new Time(date))
    }

    public func addCRLEntry(userCertificateSerial: BigInt, revocationDate: Date, reason: Int64): X509v2CRLBuilder {
    tbsGen.addCRLEntry(new ASN1Integer(userCertificateSerial), new Time(revocationDate), reason)
    return this
    }

    public func addCRL(other: X509CRLHolder): X509v2CRLBuilder {
    let revocations: TBSCertList = other.toASN1Structure().getTBSCertList()
    if (revocations != null)        {
            for (Enumeration en = revocations.getRevokedCertificateEnumeration(); en.hasMoreElements();)
            {
                tbsGen.addCRLEntry(ASN1Sequence.getInstance(((ASN1Encodable)en.nextElement()).toASN1Primitive())) {
        ;
            }
    }
    return this
    }

    public func addExtension(oid: ASN1ObjectIdentifier, isCritical: Bool, value: ASN1Encodable): X509v2CRLBuilder {
    CertUtils.addExtension(extGenerator, oid, isCritical, value)
    return this
    }

    public func build(signer: ContentSigner): X509CRLHolder {
    tbsGen.setSignature(signer.getAlgorithmIdentifier())
    if (!extGenerator.size == 0)        {
            tbsGen.setExtensions(extGenerator.generate()) {
    }
    return CertUtils.generateFullCRL(signer, tbsGen.generateTBSCertList())
    }

}