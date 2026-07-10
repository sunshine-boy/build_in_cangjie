// BasicGCMMultiplier.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.gcm.BasicGCMMultiplier
// 模块: bouncycastle::crypto::modes::gcm

class BasicGCMMultiplier {

    public func init(H: Array<Int8>) {
    this.H = GCMUtil.asLongs(H)
    }

    public func multiplyH(x: Array<Int8>) {
    GCMUtil * x, H
    }

}