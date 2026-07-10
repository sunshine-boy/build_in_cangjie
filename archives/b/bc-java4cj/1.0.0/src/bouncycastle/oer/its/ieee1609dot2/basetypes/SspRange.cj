// SspRange.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SspRange
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject

class SspRange {

    static public func opaque(bytes: SequenceOfOctetString): SspRange {
    return SspRange(opaque, bytes)
    }

    static public func all(): SspRange {
    return SspRange(all, DERNull.INSTANCE)
    }

    static public func bitmapSspRange(ext: BitmapSspRange): SspRange {
    return SspRange(bitmapSspRange, ext)
    }

    static public func getInstance(src: Any): SspRange {
    if (src instanceof SspRange)        {
            return (SspRange) {
        src
    }
    if (src != null)        {
            return new SspRange(ASN1TaggedObject.getContextInstance(src)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getSspRange(): ASN1Encodable {
    return sspRange
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, sspRange)
    }

}