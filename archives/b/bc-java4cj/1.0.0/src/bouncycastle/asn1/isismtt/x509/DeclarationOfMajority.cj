// DeclarationOfMajority.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.DeclarationOfMajority
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class DeclarationOfMajority {

    static public func getInstance(obj: Any): DeclarationOfMajority {
    if (obj == null || obj instanceof DeclarationOfMajority)        {
            return (DeclarationOfMajority) {
        obj
    }
    if (obj instanceof ASN1TaggedObject)        {
            return new DeclarationOfMajority(ASN1TaggedObject.getContextInstance(obj)) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return declaration
    }

    public func getType(): Int64 {
    return declaration.getTagNo()
    }

    public func notYoungerThan(): Int64 {
    if (declaration.getTagNo() != 0) {
        return -1
    }
    return ASN1Integer.getInstance(declaration, false).intValueExact()
    }

    public func fullAgeAtCountry(): ASN1Sequence {
    if (declaration.getTagNo() != 1) {
        return null
    }
    return ASN1Sequence.getInstance(declaration, false)
    }

    public func getDateOfBirth(): ASN1GeneralizedTime {
    if (declaration.getTagNo() != 2) {
        return null
    }
    return ASN1GeneralizedTime.getInstance(declaration, false)
    }

}