// KeyRingIterator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.KeyRingIterator
// 模块: bouncycastle::openpgp

use std::collection

class KeyRingIterator {

    public func hasNext(): Bool {
    return iterator.hasNext()
    }

    public func next(): Any {
    return rings[iterator.next(])
    }

    public func remove() {
    throw Error("remove not available")
    }

}