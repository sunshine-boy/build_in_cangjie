// KMIPKeyBlock.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPKeyBlock
// 模块: bouncycastle::kmip::wire::object

use bouncycastle::kmip::wire::enumeration::KMIPCryptographicAlgorithm
use bouncycastle::kmip::wire::enumeration::KMIPKeyCompressionType
use bouncycastle::kmip::wire::enumeration::KMIPKeyFormatType

class KMIPKeyBlock {

    public func getKeyFormatType(): KMIPKeyFormatType {
    return keyFormatType
    }

    public func setKeyFormatType(keyFormatType: KMIPKeyFormatType) {
    this.keyFormatType = keyFormatType
    }

    public func getKeyCompressionType(): KMIPKeyCompressionType {
    return keyCompressionType
    }

    public func setKeyCompressionType(keyCompressionType: KMIPKeyCompressionType) {
    this.keyCompressionType = keyCompressionType
    }

    public func getKeyValue(): Array<Int8> {
    return keyValue
    }

    public func setKeyValue(keyValue: Array<Int8>) {
    this.keyValue = keyValue
    }

    public func getCryptographicAlgorithm(): KMIPCryptographicAlgorithm {
    return cryptographicAlgorithm
    }

    public func setCryptographicAlgorithm(KMIPCryptographicAlgorithm: KMIPCryptographicAlgorithm) {
    this.cryptographicAlgorithm = KMIPCryptographicAlgorithm
    }

    public func getCryptographicLength(): Int64 {
    return cryptographicLength
    }

    public func setCryptographicLength(cryptographicLength: Int64) {
    this.cryptographicLength = cryptographicLength
    }

    public func getKeyWrappingData(): KMIPKeyWrappingData {
    return KMIPKeyWrappingData
    }

    public func setKeyWrappingData(KMIPKeyWrappingData: KMIPKeyWrappingData) {
    this.KMIPKeyWrappingData = KMIPKeyWrappingData
    }

}