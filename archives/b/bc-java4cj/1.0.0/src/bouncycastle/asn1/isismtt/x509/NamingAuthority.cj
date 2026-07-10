// NamingAuthority.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.NamingAuthority
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::isismtt::ISISMTTObjectIdentifiers
use bouncycastle::asn1::x500::DirectoryString
use std::collection

class NamingAuthority {

    static public func getInstance(obj: Any): NamingAuthority {
    if (obj == null || obj instanceof NamingAuthority)        {
            return (NamingAuthority) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new NamingAuthority((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func getNamingAuthorityId(): ASN1ObjectIdentifier {
    return namingAuthorityId
    }

    public func getNamingAuthorityText(): DirectoryString {
    return namingAuthorityText
    }

    public func getNamingAuthorityUrl(): String {
    return namingAuthorityUrl
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(3)
    if (namingAuthorityId != null)        {
            vec.add(namingAuthorityId) {
    }
    if (namingAuthorityUrl != null)        {
            vec.append(new DERIA5String(namingAuthorityUrl, true)) {
    }
    if (namingAuthorityText != null)        {
            vec.add(namingAuthorityText) {
    }
    return DERSequence(vec)
    }

}