// OtherRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OtherRecipientInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class OtherRecipientInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OtherRecipientInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getType(): ASN1ObjectIdentifier {
    return oriType
    }

    public func getValue(): ASN1Encodable {
    return oriValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(oriType, oriValue)
    }

}