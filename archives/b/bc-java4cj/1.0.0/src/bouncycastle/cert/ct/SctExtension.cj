// SctExtension.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.SctExtension
// 模块: bouncycastle::cert::ct

use bouncycastle::util::Arrays

class SctExtension {

    public func getExtensionType(): Int64 {
    return extensionType
    }

    public func getExtensionData(): Array<Int8> {
    return Arrays.clone(extensionData)
    }

}