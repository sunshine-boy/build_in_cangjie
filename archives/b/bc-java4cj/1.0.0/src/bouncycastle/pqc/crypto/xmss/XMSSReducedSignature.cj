// XMSSReducedSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSReducedSignature
// 模块: bouncycastle::pqc::crypto::xmss

use std::collection

class XMSSReducedSignature {

    public func withWOTSPlusSignature(val: WOTSPlusSignature): Builder {
    wotsPlusSignature = val
    return this
    }

    public func withAuthPath(val: XMSSNode): Builder {
    authPath = val
    return this
    }

    public func withReducedSignature(val: Array<Int8>): Builder {
    reducedSignature = XMSSUtil.cloneArray(val)
    return this
    }

    public func build(): XMSSReducedSignature {
    return XMSSReducedSignature(this)
    }

    public func toByteArray(): Array<Int8> {
    // signature || authentication path
    n path */        int n = params.getTreeDigestSize()
    let signatureSize: Int64 = params.getWOTSPlus().getParams().getLen() * n
    let authPathSize: Int64 = params.getHeight() * n
    let totalSize: Int64 = signatureSize + authPathSize
    let out: Array<Int8> = Array<Int8>(totalSize)
    let position: Int64 = 0
    // copy signature
    nature */        byte[][] signature = this.wotsPlusSignature.toByteArray()
    for (i in 0..signature.size) {
        XMSSUtil.copyBytesAtOffset(out, signature[i], position)
        position += n
    }
    // copy authentication path
    n path */        for (int i = 0; i < authPath.size; i++)        {
            byte[] value = authPath[i].getValue();
            XMSSUtil.copyBytesAtOffset(out, value, position);
            position += n;
        }
    return out
    }

    public func getParams(): XMSSParameters {
    return params
    }

    public func getWOTSPlusSignature(): WOTSPlusSignature {
    return wotsPlusSignature
    }

    public func getAuthPath(): XMSSNode {
    return authPath
    }

}