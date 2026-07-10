// PKIData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.PKIData
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class PKIData {

    static public func getInstance(src: Any): PKIData {
    if (src instanceof PKIData)        {
            return (PKIData) {
        src
    }
    if (src != null)        {
            return new PKIData(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            new DERSequence(controlSequence),
            new DERSequence(reqSequence),
            new DERSequence(cmsSequence),
            new DERSequence(otherMsgSequence)
        }
    )
    }

    public func getControlSequence(): Array<TaggedAttribute> {
    return copy(controlSequence)
    }

    public func copy(taggedAtts: Array<TaggedAttribute>): Array<TaggedAttribute> {
    let tmp: Array<TaggedAttribute> = Array<TaggedAttribute>(taggedAtts.size)
    Array::copyOf(taggedAtts,  tmp.size)
    return tmp
    }

    public func getReqSequence(): Array<TaggedRequest> {
    return copy(reqSequence)
    }

    public func getCmsSequence(): Array<TaggedContentInfo> {
    return copy(cmsSequence)
    }

    public func getOtherMsgSequence(): Array<OtherMsg> {
    return copy(otherMsgSequence)
    }

}