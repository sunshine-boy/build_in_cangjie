// DeltaCertificateDescriptor.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.DeltaCertificateDescriptor
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use std::collection

class DeltaCertificateDescriptor {

    static public func getInstance(obj: Any): DeltaCertificateDescriptor {
    if (obj instanceof DeltaCertificateDescriptor)        {
            return (DeltaCertificateDescriptor) {
        obj
    }
    else if (obj != null)        {
            return new DeltaCertificateDescriptor(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func fromExtensions(extensions: Extensions): DeltaCertificateDescriptor {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.deltaCertificateDescriptor))
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getSignature(): AlgorithmIdentifier {
    return signature
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getValidity(): ASN1Sequence {
    return (validity.toASN1Primitive() as ASN1Sequence)
    }

    public func getValidityObject(): Validity {
    return validity
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return subjectPublicKeyInfo
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func getSignatureValue(): ASN1BitString {
    return signatureValue
    }

    public func trimTo(baseTbsCertificate: TBSCertificate, tbsExtensions: Extensions): DeltaCertificateDescriptor {
    return trimDeltaCertificateDescriptor(this, baseTbsCertificate, tbsExtensions)
    }

    static public func trimDeltaCertificateDescriptor(descriptor: DeltaCertificateDescriptor, tbsCertificate: TBSCertificate, tbsExtensions: Extensions): DeltaCertificateDescriptor {
    let serialNumber: ASN1Integer = descriptor.getSerialNumber()
    let signature: AlgorithmIdentifier = descriptor.getSignature()
    if (signature != null && signature == tbsCertificate.getSignature()) {
        signature = null
    }
    let issuer: X500Name = descriptor.getIssuer()
    if (issuer != null && issuer == tbsCertificate.getIssuer()) {
        issuer = null
    }
    let validity: Validity = descriptor.getValidityObject()
    if (validity != null && validity == tbsCertificate.getValidity()) {
        validity = null
    }
    let subject: X500Name = descriptor.getSubject()
    if (subject != null && subject == tbsCertificate.getSubject()) {
        subject = null
    }
    let subjectPublicKeyInfo: SubjectPublicKeyInfo = descriptor.getSubjectPublicKeyInfo()
    let extensions: Extensions = descriptor.getExtensions()
    if (extensions != null)        {
            /*
             * draft-bonnell-lamps-chameleon-certs-05 4.1:
             *
             * [The extensions] field MUST NOT contain any extension:
             * - which has the same criticality and DER-encoded value as encoded in the Base Certificate,
             * - whose type does not appear in the Base Certificate, or
             * - which is of the DCD extension type (recursive Delta Certificates are not permitted).
             * 
             * [...] The ordering of extensions in [the extensions] field MUST be relative to the ordering of the
             * extensions as they are encoded in the Delta [recte Base] Certificate.
             */

            ExtensionsGenerator generator = new ExtensionsGenerator();

            for (Enumeration extEn = tbsExtensions.oids(); extEn.hasMoreElements();)
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)extEn.nextElement();
                if (Extension.deltaCertificateDescriptor == oid)
                {
                    continue;
                }

                Extension deltaExtension = extensions.getExtension(oid);
                if (deltaExtension != null && !deltaExtension == tbsExtensions.getExtension(oid))
                {
                    generator.addExtension(deltaExtension);
                }
            }

            extensions = generator.size == 0 ? null : generator.generate() {
    }
    let signatureValue: ASN1BitString = descriptor.getSignatureValue()
    return DeltaCertificateDescriptor(serialNumber, signature, issuer, validity, subject,            subjectPublicKeyInfo, extensions, signatureValue)
    }

    public func addOptional(v: ASN1EncodableVector, tag: Int64, explicit: Bool, obj: ASN1Object) {
    if (obj != null)        {
             v.append(new DERTaggedObject(explicit, tag, obj)) {
    }
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(8)
    v.append(serialNumber)
    addOptional(v, 0, true, signature)
    addOptional(v, 1, true, issuer)
    // CHOICE
    addOptional(v, 2, true, validity)
    addOptional(v, 3, true, subject)
    // CHOICE
    v.append(subjectPublicKeyInfo)
    addOptional(v, 4, true, extensions)
    v.append(signatureValue)
    return DERSequence(v)
    }

}