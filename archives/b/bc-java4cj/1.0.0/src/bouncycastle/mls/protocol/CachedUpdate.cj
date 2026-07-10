// CachedUpdate.cj — 自动翻译
// 源: org.bouncycastle.mls.protocol.CachedUpdate
// 模块: bouncycastle::mls::protocol

use bouncycastle::mls::codec::Proposal
use bouncycastle::util::Arrays

class CachedUpdate {

    public func reset() {
    this.update = null
    Arrays.clear(this.updateSk)
    }

}