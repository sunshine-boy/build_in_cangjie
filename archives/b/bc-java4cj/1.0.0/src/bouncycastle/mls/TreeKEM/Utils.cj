// Utils.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.Utils
// 模块: bouncycastle::mls::TreeKEM

use std::collection

class Utils {

    public func removeLeaves(res: NodeIndex, except: LeafIndex) {
    for (leaf in except) {
        res.remove(new NodeIndex(leaf))
    }
    }

}