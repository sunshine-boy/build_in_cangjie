// OtherMsg.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.OtherMsg
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class OtherMsg {

    static public func getInstance(o: Any): OtherMsg {
    if (o instanceof OtherMsg)        {
            return (OtherMsg) {
        o
    }
    if (o != null)        {
            return new OtherMsg(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(bodyPartID)
    v.append(otherMsgType)
    v.append(otherMsgValue)
    return DERSequence(v)
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getOtherMsgType(): ASN1ObjectIdentifier {
    return otherMsgType
    }

    public func getOtherMsgValue(): ASN1Encodable {
    return otherMsgValue
    }

}