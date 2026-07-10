// SequenceOfPsidSsp.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfPsidSsp
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfPsidSsp {

    static public func getInstance(o: Any): SequenceOfPsidSsp {
    if (o instanceof SequenceOfPsidSsp)        {
            return (SequenceOfPsidSsp) {
        o
    }
    if (o != null)        {
            return new SequenceOfPsidSsp(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getPsidSsps(): PsidSsp {
    return psidSsps
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(this.psidSsps)
    }

    public func setItems(items: PsidSsp): Builder {
    this.items = items
    return this
    }

    public func setItem(items: PsidSsp...): Builder {
    var i = 0
    while (i != items.size) {
        let item: PsidSsp = items[i]
        this.items.append(item)
        i++
    }
    return this
    }

    public func createSequenceOfPsidSsp(): SequenceOfPsidSsp {
    return SequenceOfPsidSsp(items)
    }

}