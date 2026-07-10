// BodyPartList.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.BodyPartList
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class BodyPartList {

    static public func getInstance(obj: Any): BodyPartList {
    if (obj instanceof BodyPartList)        {
            return (BodyPartList) {
        obj
    }
    if (obj != null)        {
            return new BodyPartList(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getBodyPartIDs(): Array<BodyPartID> {
    return Utils.clone(bodyPartIDs)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(bodyPartIDs)
    }

}