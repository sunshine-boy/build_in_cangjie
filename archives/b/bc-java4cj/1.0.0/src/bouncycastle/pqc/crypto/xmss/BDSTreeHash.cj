// BDSTreeHash.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.BDSTreeHash
// 模块: bouncycastle::pqc::crypto::xmss

use std::collection
use std::io

class BDSTreeHash {

    public func getTailNode(): XMSSNode {
    return tailNode
    }

    public func clone(): BDSTreeHash {
    let th: BDSTreeHash = BDSTreeHash(this.initialHeight)
    th.tailNode = this.tailNode
    th.height = this.height
    th.nextIndex = this.nextIndex
    th.initialized = this.initialized
    th.finished = this.finished
    return th
    }

}