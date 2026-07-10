// MissingCrlIdentifier.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.MissingCrlIdentifier
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::basetypes::CrlSeries
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId3

class MissingCrlIdentifier {

    static public func getInstance(src: Any): MissingCrlIdentifier {
    if (src instanceof MissingCrlIdentifier)        {
            return (MissingCrlIdentifier) {
        src
    }
    if (src != null)        {
            return new MissingCrlIdentifier(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(cracaId, crlSeries)
    }

    public func getCracaId(): HashedId3 {
    return cracaId
    }

    public func getCrlSeries(): CrlSeries {
    return crlSeries
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setCracaId(cracaId: HashedId3): Builder {
    this.cracaId = cracaId
    return this
    }

    public func setCrlSeries(crlSeries: CrlSeries): Builder {
    this.crlSeries = crlSeries
    return this
    }

    public func createMissingCrlIdentifier(): MissingCrlIdentifier {
    return MissingCrlIdentifier(cracaId, crlSeries)
    }

}