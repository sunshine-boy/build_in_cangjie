// SequenceOfPsidSspRange.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfPsidSspRange
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfPsidSspRange {

    static public func getInstance(o: Any): SequenceOfPsidSspRange {
    if (o instanceof SequenceOfPsidSspRange)        {
            return (SequenceOfPsidSspRange) {
        o
    }
    if (o != null)        {
            return new SequenceOfPsidSspRange(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPsidSspRanges(): PsidSspRange {
    return psidSspRanges
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let avec: ASN1EncodableVector = ASN1EncodableVector()
    var it = psidSspRanges.iterator()
    while (it.hasNext()) {
        it.next())
        )        {
            avec.add((ASN1Encodable
    }
    return DERSequence(avec)
    }

    public func add(ranges: PsidSspRange...): Builder {
    psidSspRanges.appendAll([ranges])
    return this
    }

    public func build(): SequenceOfPsidSspRange {
    return SequenceOfPsidSspRange(psidSspRanges)
    }

}