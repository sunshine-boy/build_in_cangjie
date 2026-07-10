// TaggedContentInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.TaggedContentInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::ContentInfo

class TaggedContentInfo {

    static public func getInstance(o: Any): TaggedContentInfo {
    if (o instanceof TaggedContentInfo)        {
            return (TaggedContentInfo) {
        o
    }
    if (o != null)        {
            return new TaggedContentInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(bodyPartID, contentInfo)
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getContentInfo(): ContentInfo {
    return contentInfo
    }

}