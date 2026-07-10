// SubjectPermissions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SubjectPermissions
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfPsidSspRange

class SubjectPermissions {

    static public func explicit(range: SequenceOfPsidSspRange): SubjectPermissions {
    return SubjectPermissions(explicit, range)
    }

    static public func all(): SubjectPermissions {
    return SubjectPermissions(all, DERNull.INSTANCE)
    }

    static public func getInstance(src: Any): SubjectPermissions {
    if (src instanceof SubjectPermissions)        {
            return (SubjectPermissions) {
        src
    }
    if (src != null)        {
            return new SubjectPermissions(ASN1TaggedObject.getContextInstance(src)) {
    }
    return null
    }

    public func getSubjectPermissions(): ASN1Encodable {
    return subjectPermissions
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, subjectPermissions)
    }

}