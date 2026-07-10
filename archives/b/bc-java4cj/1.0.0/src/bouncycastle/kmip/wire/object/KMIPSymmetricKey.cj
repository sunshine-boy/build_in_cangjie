// KMIPSymmetricKey.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPSymmetricKey
// 模块: bouncycastle::kmip::wire::object

class KMIPSymmetricKey {

    public func getKeyBlock(): KMIPKeyBlock {
    return keyBlock
    }

    public func setKeyBlock(keyBlock: KMIPKeyBlock) {
    this.keyBlock = keyBlock
    }

}