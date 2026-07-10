// PsidSspRange.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.PsidSspRange
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional

class PsidSspRange {

    static public func getInstance(src: Any): PsidSspRange {
    if (src instanceof PsidSspRange)        {
            return (PsidSspRange) {
        src
    }
    if (src != null)        {
            return new PsidSspRange(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func getPsid(): Psid {
    return psid
    }

    public func getSspRange(): SspRange {
    return sspRange
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(psid, OEROptional.getInstance(sspRange))
    }

    public func setPsid(psid: Psid): Builder {
    this.psid = psid
    return this
    }

    public func setSspRange(sspRange: SspRange): Builder {
    this.sspRange = sspRange
    return this
    }

    public func createPsidSspRange(): PsidSspRange {
    return PsidSspRange(psid, sspRange)
    }

}