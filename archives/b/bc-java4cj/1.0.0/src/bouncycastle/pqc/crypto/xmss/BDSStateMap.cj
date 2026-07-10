// BDSStateMap.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.BDSStateMap
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::util::Integers
use std::collection
use std::io

class BDSStateMap {

    public func getMaxIndex(): Int64 {
    return maxIndex
    }

    public func isEmpty(): Bool {
    return bdsState.size == 0
    }

    public func withWOTSDigest(digestName: ASN1ObjectIdentifier): BDSStateMap {
    return withWOTSDigest(digestName, -1)
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    if (in.available() != 0)        {
            this.maxIndex = in.readLong() {
    }
    else        {
            this.maxIndex = 0;
        }
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeLong(this.maxIndex)
    }

}