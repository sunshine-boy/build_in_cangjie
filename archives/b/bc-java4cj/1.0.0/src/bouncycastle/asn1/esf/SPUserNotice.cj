// SPUserNotice.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SPUserNotice
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::DisplayText
use bouncycastle::asn1::x509::NoticeReference
use std::collection

class SPUserNotice {

    static public func getInstance(obj: Any): SPUserNotice {
    if (obj instanceof SPUserNotice)        {
            return (SPUserNotice) {
        obj
    }
    else if (obj != null)        {
            return new SPUserNotice(ASN1Sequence.getInstance(obj));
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
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (noticeRef != null)        {
            v.add(noticeRef) {
    }
    if (explicitText != null)        {
            v.add(explicitText) {
    }
    return DERSequence(v)
    }

}