// SequenceOfPsid.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SequenceOfPsid
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfPsid {

    static public func getInstance(o: Any): SequenceOfPsid {
    if (o instanceof SequenceOfPsid)        {
            return (SequenceOfPsid) {
        o
    }
    if (o != null)        {
            return new SequenceOfPsid(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getPsids(): Psid {
    return psids
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(this.psids)
    }

    public func setItems(items: Psid): Builder {
    this.items = items
    return this
    }

    public func setItem(items: Psid...): Builder {
    var i = 0
    while (i != items.size) {
        let item: Psid = items[i]
        this.items.append(item)
        i++
    }
    return this
    }

    public func createSequenceOfPsidSsp(): SequenceOfPsid {
    return SequenceOfPsid(items)
    }

}