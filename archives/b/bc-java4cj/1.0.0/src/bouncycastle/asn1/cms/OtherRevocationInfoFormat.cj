// OtherRevocationInfoFormat.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.OtherRevocationInfoFormat
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class OtherRevocationInfoFormat {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): OtherRevocationInfoFormat {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getInfoFormat(): ASN1ObjectIdentifier {
    return otherRevInfoFormat
    }

    public func getInfo(): ASN1Encodable {
    return otherRevInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(otherRevInfoFormat, otherRevInfo)
    }

}