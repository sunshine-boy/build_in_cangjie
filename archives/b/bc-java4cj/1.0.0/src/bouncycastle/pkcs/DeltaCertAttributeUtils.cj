// DeltaCertAttributeUtils.cj — 自动翻译
// 源: org.bouncycastle.pkcs.DeltaCertAttributeUtils
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::asn1::pkcs::CertificationRequestInfo
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::operator::ContentVerifierProvider
use std::collection

class DeltaCertAttributeUtils {

    static public func isDeltaRequestSignatureValid(baseRequest: PKCS10CertificationRequest, contentVerifierProvider: ContentVerifierProvider): Bool {
    let attributes: Array<Attribute> = baseRequest.getAttributes(DeltaCertificateRequestAttributeValueBuilder.deltaCertificateRequest)
    let deltaReq: DeltaCertificateRequestAttributeValue = DeltaCertificateRequestAttributeValue(attributes[0])
    attributes = baseRequest.getAttributes(deltaCertificateRequestSignature)
    let deltaPkcs10: CertificationRequest = baseRequest.toASN1Structure()
    let deltaInfo: CertificationRequestInfo = deltaPkcs10.getCertificationRequestInfo()
    let deltaPkcs10InfoV: ASN1EncodableVector = ASN1EncodableVector()
    deltaPkcs10InfoV.append(deltaInfo.getVersion())
    deltaPkcs10InfoV.append(deltaInfo.getSubject())
    deltaPkcs10InfoV.append(deltaInfo.getSubjectPublicKeyInfo())
    let attrSetV: ASN1EncodableVector = ASN1EncodableVector()
    var en = deltaInfo.getAttributes().getObjects()
    while (en.hasMoreElements()) {
        );            if (!attr.getAttrType().equals(deltaCertificateRequestSignature))            {
                attrSetV.append(attr);
            }
        )        {
            Attribute attr = Attribute.getInstance(en.nextElement(
    }
    deltaPkcs10InfoV.append(new DERTaggedObject(false, 0, new DERSet(attrSetV)))
    let deltaPkcs10V: ASN1EncodableVector = ASN1EncodableVector()
    deltaPkcs10V.append(new DERSequence(deltaPkcs10InfoV))
    deltaPkcs10V.append(deltaReq.getSignatureAlgorithm())
    deltaPkcs10V.append(attributes[0].getAttributeValues()[0])
    let deltaPkcs10Req: PKCS10CertificationRequest = new PKCS10CertificationRequest(CertificationRequest.getInstance(new DERSequence(deltaPkcs10V)))
    return deltaPkcs10Req.isSignatureValid(contentVerifierProvider)
    }

    static public func trimDeltaCertificateRequest(delta: DeltaCertificateRequestAttributeValue, baseRequest: PKCS10CertificationRequest): DeltaCertificateRequestAttributeValue {
    let builder: DeltaCertificateRequestAttributeValueBuilder = new DeltaCertificateRequestAttributeValueBuilder(            delta.getSubjectPKInfo())
    let subject: X500Name = delta.getSubject()
    if (subject != null && !subject == baseRequest.getSubject())        {
            builder.setSubject(subject) {
    }
    let signatureAlgorithm: AlgorithmIdentifier = delta.getSignatureAlgorithm()
    if (signatureAlgorithm != null && !signatureAlgorithm == baseRequest.getSignatureAlgorithm())        {
            builder.setSignatureAlgorithm(signatureAlgorithm) {
    }
    let extensions: Extensions = delta.getExtensions()
    if (extensions != null)        {
            // getRequestedExtensions parses the extensionRequest attribute, so only ask for
            // it once we know there are delta extensions to diff against.
            Extensions baseExtensions = baseRequest.getRequestedExtensions();
            if (baseExtensions != null)
            {
                ExtensionsGenerator generator = new ExtensionsGenerator();

                for (Enumeration en = baseExtensions.oids(); en.hasMoreElements();)
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)en.nextElement();
                    if (DeltaCertificateRequestAttributeValueBuilder.deltaCertificateRequest == oid)
                    {
                        continue;
                    }

                    Extension deltaExt = extensions.getExtension(oid);
                    if (deltaExt != null && !deltaExt == baseExtensions.getExtension(oid))
                    {
                        generator.addExtension(deltaExt);
                    }
                }

                if (!generator.size == 0)
                {
                    builder.setExtensions(generator.generate()) {
        ;
                }
    }
    else {
        // A delta extension may only replace an extension already present in the base
                // request: §4.1 forbids the extensions field from carrying an extension whose
                // type does not appear in the base. With no base extensions there is nothing
                // to replace, so every delta extension is dropped.
            }
    }
    return builder.build()
    }

}