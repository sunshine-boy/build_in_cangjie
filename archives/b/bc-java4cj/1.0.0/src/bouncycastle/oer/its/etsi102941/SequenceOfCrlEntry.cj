// SequenceOfCrlEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.SequenceOfCrlEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfCrlEntry {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfCrlEntry {
    if (o instanceof SequenceOfCrlEntry)        {
            return (SequenceOfCrlEntry) {
        o
    }
    if (o != null)        {
            return new SequenceOfCrlEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCrlEntries(): CrlEntry {
    return crlEntries
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(crlEntries.toArray(new ASN1Encodable[0]))
    }

    public func addCrlEntry(items: CrlEntry...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfCrlEntry {
    return SequenceOfCrlEntry(items)
    }

}