// MTCSignature.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCSignature
// 模块: bouncycastle::cert::plants

use bouncycastle::util::Arrays

class MTCSignature {

    public func getCosignerId(): Array<Int8> {
    return Arrays.clone(cosignerId)
    }

    public func getSignature(): Array<Int8> {
    return Arrays.clone(signature)
    }

}