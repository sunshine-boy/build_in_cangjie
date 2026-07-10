// RecipientIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RecipientIdentifier
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class RecipientIdentifier {

    static public func getInstance(o: Any): RecipientIdentifier {
    if (o == null || o instanceof RecipientIdentifier)        {
            return (RecipientIdentifier) {
        o
    }
    if (o instanceof IssuerAndSerialNumber)        {
            return new RecipientIdentifier((IssuerAndSerialNumber)o) {
    }
    if (o instanceof ASN1OctetString)        {
            return new RecipientIdentifier((ASN1OctetString)o) {
    }
    if (o instanceof ASN1Primitive)        {
            return new RecipientIdentifier((ASN1Primitive)o) {
    }
    throw new IllegalArgumentException(          "Illegal object in RecipientIdentifier: " + o.type.getName())
    }

    public func isTagged(): Bool {
    return (id instanceof ASN1TaggedObject)
    }

    public func getId(): ASN1Encodable {
    if (id instanceof ASN1TaggedObject)        {
            return ASN1OctetString.getInstance((ASN1TaggedObject)id, false) {
    }
    return IssuerAndSerialNumber.getInstance(id)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id.toASN1Primitive()
    }

}