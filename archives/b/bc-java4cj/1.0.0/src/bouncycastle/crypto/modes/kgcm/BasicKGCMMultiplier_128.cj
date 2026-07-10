// BasicKGCMMultiplier_128.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.BasicKGCMMultiplier_128
// 模块: bouncycastle::crypto::modes::kgcm

class BasicKGCMMultiplier_128 {

    public func init(H: Array<Int64>) {
    KGCMUtil_128.copy(H,  this.H)
    }

    public func multiplyH(z: Array<Int64>) {
    KGCMUtil_128 * z, H, z
    }

}