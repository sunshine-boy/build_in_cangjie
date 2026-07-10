// KMIPRequestPayloadJoinSplitKey.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadJoinSplitKey
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use bouncycastle::kmip::wire::enumeration::KMIPSecretDataType
use std::collection

class KMIPRequestPayloadJoinSplitKey {

    public func getObjectType(): KMIPObjectType {
    return objectType
    }

    public func setObjectType(objectType: KMIPObjectType) {
    this.objectType = objectType
    }

    public func getUniqueIdentifiers(): Array<KMIPUniqueIdentifier> {
    return uniqueIdentifiers
    }

    public func setUniqueIdentifiers(uniqueIdentifiers: Array<KMIPUniqueIdentifier>) {
    this.uniqueIdentifiers = uniqueIdentifiers
    }

    public func getSecretDataType(): KMIPSecretDataType {
    return secretDataType
    }

    public func setSecretDataType(secretDataType: KMIPSecretDataType) {
    this.secretDataType = secretDataType
    }

    public func getAttributes(): Object> {
    return attributes
    }

    public func setAttributes(attributes: Object>) {
    this.attributes = attributes
    }

    public func getProtectionStorageMasks(): Int64 {
    return protectionStorageMasks
    }

    public func setProtectionStorageMasks(protectionStorageMasks: Int64) {
    this.protectionStorageMasks = protectionStorageMasks
    }

}