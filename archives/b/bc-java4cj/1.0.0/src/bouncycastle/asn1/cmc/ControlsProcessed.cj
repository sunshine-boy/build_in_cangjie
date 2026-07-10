// ControlsProcessed.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.ControlsProcessed
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ControlsProcessed {

    static public func getInstance(src: Any): ControlsProcessed {
    if (src instanceof ControlsProcessed)        {
            return (ControlsProcessed) {
        src
    }
    else if (src != null)        {
            return new ControlsProcessed(ASN1Sequence.getInstance(src));
        }
    return null
    }

    public func getBodyList(): Array<BodyPartReference> {
    let tmp: Array<BodyPartReference> = Array<BodyPartReference>(bodyPartReferences.size)
    var i = 0
    while (i != bodyPartReferences.size) {
        tmp[i] = BodyPartReference.getInstance(bodyPartReferences.getObjectAt(i))
        i++
    }
    return tmp
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(bodyPartReferences)
    }

}