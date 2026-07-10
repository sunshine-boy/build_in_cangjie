// PGPOnePassSignatureList.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPOnePassSignatureList
// 模块: bouncycastle::openpgp

use bouncycastle::util::Arrays
use bouncycastle::util::Iterable
use std::collection

class PGPOnePassSignatureList {

    public func get(index: Int64): PGPOnePassSignature {
    return sigs[index]
    }

    public func size(): Int64 {
    return sigs.size
    }

    public func isEmpty(): Bool {
    return (sigs.size == 0)
    }

    public func iterator(): Iterator<PGPOnePassSignature> {
    return new Arrays.Iterator(sigs)
    }

}