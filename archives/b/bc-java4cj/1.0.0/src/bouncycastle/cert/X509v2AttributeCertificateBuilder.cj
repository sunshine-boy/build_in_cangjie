// X509v2AttributeCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509v2AttributeCertificateBuilder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::x509::AttCertIssuer
use bouncycastle::asn1::x509::Attribute
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::V2AttributeCertificateInfoGenerator
use bouncycastle::operator::ContentSigner
use std::collection
use std::math

class to {

    public func addAttribute(attrType: ASN1ObjectIdentifier, attrValue: ASN1Encodable): X509v2AttributeCertificateBuilder {
    acInfoGen.addAttribute(new Attribute(attrType, new DERSet(attrValue)))
    return this
    }

    public func setIssuerUniqueId(iui: Array<Bool>) {
    acInfoGen.setIssuerUniqueID(CertUtils.booleanToBitString(iui))
    }

    public func addExtension(oid: ASN1ObjectIdentifier, isCritical: Bool, value: ASN1Encodable): X509v2AttributeCertificateBuilder {
    CertUtils.addExtension(extGenerator, oid, isCritical, value)
    return this
    }

    public func build(signer: ContentSigner): X509AttributeCertificateHolder {
    acInfoGen.setSignature(signer.getAlgorithmIdentifier())
    if (!extGenerator.size == 0)        {
            acInfoGen.setExtensions(extGenerator.generate()) {
    }
    return CertUtils.generateFullAttrCert(signer, acInfoGen.generateAttributeCertificateInfo())
    }

}