// KMIPSymmetricKeyAttribute.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.attribute.KMIPSymmetricKeyAttribute
// 模块: bouncycastle::kmip::wire::attribute

use bouncycastle::kmip::wire::enumeration::KMIPCryptographicAlgorithm

class KMIPSymmetricKeyAttribute {

    public func getCryptographicAlgorithm(): KMIPCryptographicAlgorithm {
    return cryptographicAlgorithm
    }

    public func getCryptographicLength(): Int64 {
    return cryptographicLength
    }

    public func getCryptographicUsageMask(): Int64 {
    return cryptographicUsageMask
    }

    public func setCryptographicAlgorithm(cryptographicAlgorithm: KMIPCryptographicAlgorithm) {
    this.cryptographicAlgorithm = cryptographicAlgorithm
    }

    public func setCryptographicLength(cryptographicLength: Int64) {
    this.cryptographicLength = cryptographicLength
    }

    public func setCryptographicUsageMask(cryptographicUsageMask: Int64) {
    this.cryptographicUsageMask = cryptographicUsageMask
    }

}