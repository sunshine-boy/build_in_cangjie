// OriginatorIdentifierOrKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OriginatorIdentifierOrKey
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::SubjectKeyIdentifier

class OriginatorIdentifierOrKey {

    static public func getInstance(o: ASN1TaggedObject, explicit: Bool): OriginatorIdentifierOrKey {
    if (!explicit)        {
            throw new IllegalArgumentException(
                    "Can't implicitly tag OriginatorIdentifierOrKey") {
    }
    return getInstance(o.getExplicitBaseObject())
    }

    public func getId(): ASN1Encodable {
    return id
    }

    public func getIssuerAndSerialNumber(): IssuerAndSerialNumber {
    if (id instanceof IssuerAndSerialNumber)        {
            return (IssuerAndSerialNumber) {
        id
    }
    return null
    }

    public func getSubjectKeyIdentifier(): SubjectKeyIdentifier {
    let tag0: ASN1TaggedObject = ASN1TaggedObject.getContextOptional(id, 0)
    return (if(tag0 == null) { null } else { SubjectKeyIdentifier.getInstance(tag0, false) })
    }

    public func getOriginatorKey(): OriginatorPublicKey {
    let tag1: ASN1TaggedObject = ASN1TaggedObject.getContextOptional(id, 1)
    return (if(tag1 == null) { null } else { OriginatorPublicKey.getInstance(tag1, false) })
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id.toASN1Primitive()
    }

}