// BasicKGCMMultiplier_512.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.kgcm.BasicKGCMMultiplier_512
// 模块: bouncycastle::crypto::modes::kgcm

class BasicKGCMMultiplier_512 {

    public func init(H: Array<Int64>) {
    KGCMUtil_512.copy(H,  this.H)
    }

    public func multiplyH(z: Array<Int64>) {
    KGCMUtil_512 * z, H, z
    }

}