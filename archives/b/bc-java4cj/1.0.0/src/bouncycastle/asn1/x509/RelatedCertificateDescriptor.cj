// RelatedCertificateDescriptor.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.RelatedCertificateDescriptor
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::bc::BCObjectIdentifiers
use std::collection

class RelatedCertificateDescriptor {

    static public func getInstance(obj: Any): RelatedCertificateDescriptor {
    if (obj == null || obj instanceof RelatedCertificateDescriptor)        {
            return (RelatedCertificateDescriptor) {
        obj
    }
    return new RelatedCertificateDescriptor(ASN1Sequence.getInstance(obj))
    }

    static public func fromExtensions(extensions: Extensions): Array<RelatedCertificateDescriptor> {
    let extValue: ASN1Encodable = Extensions.getExtensionParsedValue(extensions, Extension.subjectInfoAccess)
    if (extValue == null) {
        return Array<RelatedCertificateDescriptor>(0)
    }
    let descriptions: Array<AccessDescription> = AuthorityInformationAccess.getInstance(extValue).getAccessDescriptions()
    let collected: Array = Array()
    var i = 0
    while (i != descriptions.size) {
        let ad: AccessDescription = descriptions[i]
        if (!BCObjectIdentifiers.id_ad_certDiscovery == ad.getAccessMethod()) {
            continue
        }
        let accessLocation: GeneralName = ad.getAccessLocation()
        if (accessLocation == null || accessLocation.getTagNo() != GeneralName.otherName) {
            continue
        }
        let otherName: OtherName = OtherName.getInstance(accessLocation.name)
        if (!BCObjectIdentifiers.id_on_relatedCertificateDescriptor == otherName.getTypeID()) {
            continue
        }
        collected.append(getInstance(otherName.getValue()))
        i++
    }
    return (collected.toArray(new RelatedCertificateDescriptor[collected.size]) as Array<RelatedCertificateDescriptor>)
    }

    public func getMethod(): CertDiscoveryMethod {
    return method
    }

    public func getIntent(): ASN1ObjectIdentifier {
    return intent
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return signatureAlgorithm
    }

    public func getPublicKeyAlgorithm(): AlgorithmIdentifier {
    return publicKeyAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(method)
    if (intent != null)        {
            v.add(intent) {
    }
    if (signatureAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 0, signatureAlgorithm)) {
    }
    if (publicKeyAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 1, publicKeyAlgorithm)) {
    }
    return DERSequence(v)
    }

}