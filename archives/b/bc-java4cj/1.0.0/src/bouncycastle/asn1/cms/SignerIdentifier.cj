// SignerIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.SignerIdentifier
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class SignerIdentifier {

    static public func getInstance(o: Any): SignerIdentifier {
    if (o == null || o instanceof SignerIdentifier)        {
            return (SignerIdentifier) {
        o
    }
    if (o instanceof IssuerAndSerialNumber)        {
            return new SignerIdentifier((IssuerAndSerialNumber)o) {
    }
    if (o instanceof ASN1OctetString)        {
            return new SignerIdentifier((ASN1OctetString)o) {
    }
    if (o instanceof ASN1Primitive)        {
            return new SignerIdentifier((ASN1Primitive)o) {
    }
    throw new IllegalArgumentException(             "Illegal object in SignerIdentifier: " + o.type.getName())
    }

    public func isTagged(): Bool {
    return (id instanceof ASN1TaggedObject)
    }

    public func getId(): ASN1Encodable {
    if (id instanceof ASN1TaggedObject)        {
            return ASN1OctetString.getInstance((ASN1TaggedObject)id, false) {
    }
    return id
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id.toASN1Primitive()
    }

}