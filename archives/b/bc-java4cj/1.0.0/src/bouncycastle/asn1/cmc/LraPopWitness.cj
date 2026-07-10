// LraPopWitness.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.LraPopWitness
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class LraPopWitness {

    static public func getInstance(o: Any): LraPopWitness {
    if (o instanceof LraPopWitness)        {
            return (LraPopWitness) {
        o
    }
    if (o != null)        {
            return new LraPopWitness(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPkiDataBodyid(): BodyPartID {
    return pkiDataBodyid
    }

    public func getBodyIds(): Array<BodyPartID> {
    let rv: Array<BodyPartID> = Array<BodyPartID>(bodyIds.size)
    var i = 0
    while (i != bodyIds.size) {
        rv[i] = BodyPartID.getInstance(bodyIds.getObjectAt(i))
        i++
    }
    return rv
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(pkiDataBodyid, bodyIds)
    }

}