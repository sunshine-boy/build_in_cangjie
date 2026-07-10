// BitmapSspRange.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.BitmapSspRange
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::its::ItsUtils
use bouncycastle::util::Arrays
use std::collection

class BitmapSspRange {

    static public func getInstance(o: Any): BitmapSspRange {
    if (o instanceof BitmapSspRange)        {
            return (BitmapSspRange) {
        o
    }
    else if (o != null)        {
            return new BitmapSspRange(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getSspValue(): ASN1OctetString {
    return sspValue
    }

    public func getSspBitMask(): ASN1OctetString {
    return sspBitMask
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(sspValue, sspBitMask)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setSspValue(sspValue: ASN1OctetString): Builder {
    this.sspValue = sspValue
    return this
    }

    public func setSspBitMask(sspBitMask: ASN1OctetString): Builder {
    this.sspBitMask = sspBitMask
    return this
    }

    public func createBitmapSspRange(): BitmapSspRange {
    return BitmapSspRange(sspValue, sspBitMask)
    }

}