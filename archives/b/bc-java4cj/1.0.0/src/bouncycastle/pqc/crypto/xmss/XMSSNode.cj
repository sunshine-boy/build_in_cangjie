// XMSSNode.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSNode
// 模块: bouncycastle::pqc::crypto::xmss

use std::io

class XMSSNode {

    public func getHeight(): Int64 {
    return height
    }

    public func getValue(): Array<Int8> {
    return XMSSUtil.cloneArray(value)
    }

}