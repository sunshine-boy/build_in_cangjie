// UserNotice.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.UserNotice
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class UserNotice {

    static public func getInstance(obj: Any): UserNotice {
    if (obj instanceof UserNotice)        {
            return (UserNotice) {
        obj
    }
    if (obj != null)        {
            return new UserNotice(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getNoticeRef(): NoticeReference {
    return noticeRef
    }

    public func getExplicitText(): DisplayText {
    return explicitText
    }

    public func toASN1Primitive(): ASN1Primitive {
    let av: ASN1EncodableVector = ASN1EncodableVector(2)
    if (noticeRef != null)        {
            av.add(noticeRef) {
    }
    if (explicitText != null)        {
            av.add(explicitText) {
    }
    return DERSequence(av)
    }

}