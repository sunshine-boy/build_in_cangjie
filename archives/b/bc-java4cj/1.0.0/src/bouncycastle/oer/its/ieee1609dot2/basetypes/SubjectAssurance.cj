// SubjectAssurance.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SubjectAssurance
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString

class SubjectAssurance {

    static public func getInstance(o: Any): SubjectAssurance {
    if (o instanceof SubjectAssurance)        {
            return (SubjectAssurance) {
        o
    }
    if (o != null)        {
            return new SubjectAssurance(DEROctetString.getInstance(o)) {
    }
    return null
    }

}