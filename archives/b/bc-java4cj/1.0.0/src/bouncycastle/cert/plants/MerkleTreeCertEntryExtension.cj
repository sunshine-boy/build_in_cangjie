// MerkleTreeCertEntryExtension.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MerkleTreeCertEntryExtension
// 模块: bouncycastle::cert::plants

use bouncycastle::util::Arrays

class MerkleTreeCertEntryExtension {

    public func getExtensionType(): Int64 {
    return extensionType
    }

    public func getExtensionData(): Array<Int8> {
    return Arrays.clone(extensionData)
    }

}