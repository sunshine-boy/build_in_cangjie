// ArchiveTimeStampSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.ArchiveTimeStampSequence
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class ArchiveTimeStampSequence {

    static public func getInstance(obj: final Object): ArchiveTimeStampSequence {
    if (obj instanceof ArchiveTimeStampSequence)        {
            return (ArchiveTimeStampSequence) {
        obj
    }
    else if (obj != null)        {
            return new ArchiveTimeStampSequence(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getArchiveTimeStampChains(): Array<ArchiveTimeStampChain> {
    let rv: Array<ArchiveTimeStampChain> = Array<ArchiveTimeStampChain>(archiveTimeStampChains.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = ArchiveTimeStampChain.getInstance(archiveTimeStampChains.getObjectAt(i))
        i++
    }
    return rv
    }

    public func size(): Int64 {
    return archiveTimeStampChains.size
    }

    public func append(chain: ArchiveTimeStampChain): ArchiveTimeStampSequence {
    let v: ASN1EncodableVector = new ASN1EncodableVector(archiveTimeStampChains.size + 1)
    var i = 0
    while (i != archiveTimeStampChains.size) {
        v.append(archiveTimeStampChains.getObjectAt(i))
        i++
    }
    v.append(chain)
    return new ArchiveTimeStampSequence(new DERSequence(v))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return archiveTimeStampChains
    }

}