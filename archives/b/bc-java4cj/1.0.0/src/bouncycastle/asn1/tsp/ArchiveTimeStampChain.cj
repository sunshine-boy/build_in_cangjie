// ArchiveTimeStampChain.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.ArchiveTimeStampChain
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class ArchiveTimeStampChain {

    static public func getInstance(obj: final Object): ArchiveTimeStampChain {
    if (obj instanceof ArchiveTimeStampChain)        {
            return (ArchiveTimeStampChain) {
        obj
    }
    else if (obj != null)        {
            return new ArchiveTimeStampChain(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getArchiveTimestamps(): Array<ArchiveTimeStamp> {
    let rv: Array<ArchiveTimeStamp> = Array<ArchiveTimeStamp>(archiveTimeStamps.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = ArchiveTimeStamp.getInstance(archiveTimeStamps.getObjectAt(i))
        i++
    }
    return rv
    }

    public func append(archiveTimeStamp: final ArchiveTimeStamp): ArchiveTimeStampChain {
    let v: ASN1EncodableVector = new ASN1EncodableVector(archiveTimeStamps.size + 1)
    var i = 0
    while (i != archiveTimeStamps.size) {
        v.append(archiveTimeStamps.getObjectAt(i))
        i++
    }
    v.append(archiveTimeStamp)
    return new ArchiveTimeStampChain(new DERSequence(v))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return archiveTimeStamps
    }

}