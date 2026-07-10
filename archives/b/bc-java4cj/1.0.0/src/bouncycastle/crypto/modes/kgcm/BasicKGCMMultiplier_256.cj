// BasicKGCMMultiplier_256.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.BasicKGCMMultiplier_256
// 模块: bouncycastle::crypto::modes::kgcm

class BasicKGCMMultiplier_256 {

    public func init(H: Array<Int64>) {
    KGCMUtil_256.copy(H,  this.H)
    }

    public func multiplyH(z: Array<Int64>) {
    KGCMUtil_256 * z, H, z
    }

}