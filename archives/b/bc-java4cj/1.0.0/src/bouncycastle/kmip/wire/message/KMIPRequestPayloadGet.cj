// KMIPRequestPayloadGet.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadGet
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::enumeration::KMIPKeyCompressionType
use bouncycastle::kmip::wire::enumeration::KMIPKeyFormatType
use bouncycastle::kmip::wire::enumeration::KMIPKeyWrapType

class KMIPRequestPayloadGet {

    public func getUniqueIdentifier(): KMIPUniqueIdentifier {
    return uniqueIdentifier
    }

    public func setUniqueIdentifier(uniqueIdentifier: KMIPUniqueIdentifier) {
    this.uniqueIdentifier = uniqueIdentifier
    }

    public func getKeyFormatType(): KMIPKeyFormatType {
    return keyFormatType
    }

    public func setKeyFormatType(keyFormatType: KMIPKeyFormatType) {
    this.keyFormatType = keyFormatType
    }

    public func getKeyWrapType(): KMIPKeyWrapType {
    return keyWrapType
    }

    public func setKeyWrapType(keyWrapType: KMIPKeyWrapType) {
    this.keyWrapType = keyWrapType
    }

    public func getKeyCompressionType(): KMIPKeyCompressionType {
    return keyCompressionType
    }

    public func setKeyCompressionType(keyCompressionType: KMIPKeyCompressionType) {
    this.keyCompressionType = keyCompressionType
    }

    public func getKeyWrappingSpecification(): String {
    return keyWrappingSpecification
    }

    public func setKeyWrappingSpecification(keyWrappingSpecification: String) {
    this.keyWrappingSpecification = keyWrappingSpecification
    }

}