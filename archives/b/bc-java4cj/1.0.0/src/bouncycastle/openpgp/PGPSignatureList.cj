// PGPSignatureList.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignatureList
// 模块: bouncycastle::openpgp

use bouncycastle::util::Arrays
use bouncycastle::util::Iterable
use std::collection

class PGPSignatureList {

    public func get(index: Int64): PGPSignature {
    return sigs[index]
    }

    public func size(): Int64 {
    return sigs.size
    }

    public func isEmpty(): Bool {
    return (sigs.size == 0)
    }

    public func iterator(): Iterator<PGPSignature> {
    return new Arrays.Iterator(sigs)
    }

}