// AuthorityInformationAccess.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AuthorityInformationAccess
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class AuthorityInformationAccess {

    static public func copy(descriptions: Array<AccessDescription>): Array<AccessDescription> {
    let result: Array<AccessDescription> = Array<AccessDescription>(descriptions.size)
    Array::copyOf(descriptions,  descriptions.size)
    return result
    }

    static public func getInstance(obj: Any): AuthorityInformationAccess {
    if (obj instanceof AuthorityInformationAccess)        {
            return (AuthorityInformationAccess) {
        obj
    }
    if (obj != null)        {
            return new AuthorityInformationAccess(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func fromExtensions(extensions: Extensions): AuthorityInformationAccess {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.authorityInfoAccess))
    }

    public func getAccessDescriptions(): Array<AccessDescription> {
    return copy(descriptions)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(descriptions)
    }

    public func toString(): String {
    return ("AuthorityInformationAccess: Oid(" + this.descriptions[0].getAccessMethod().getId() + ")")
    }

}