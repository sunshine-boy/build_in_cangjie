// BodyPartPath.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.BodyPartPath
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class BodyPartPath {

    static public func getInstance(obj: Any): BodyPartPath {
    if (obj instanceof BodyPartPath)        {
            return (BodyPartPath) {
        obj
    }
    if (obj != null)        {
            return new BodyPartPath(ASN1Sequence.getInstance(obj)) {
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