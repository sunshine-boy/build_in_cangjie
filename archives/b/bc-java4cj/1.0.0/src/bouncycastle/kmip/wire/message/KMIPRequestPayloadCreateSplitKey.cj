// KMIPRequestPayloadCreateSplitKey.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadCreateSplitKey
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use bouncycastle::kmip::wire::enumeration::KMIPSplitKeyMethod
use std::collection

class KMIPRequestPayloadCreateSplitKey {

    public func getObjectType(): KMIPObjectType {
    return objectType
    }

    public func setObjectType(objectType: KMIPObjectType) {
    this.objectType = objectType
    }

    public func getUniqueIdentifier(): KMIPUniqueIdentifier {
    return uniqueIdentifier
    }

    public func setUniqueIdentifier(uniqueIdentifier: KMIPUniqueIdentifier) {
    this.uniqueIdentifier = uniqueIdentifier
    }

    public func getSplitKeyParts(): Int64 {
    return splitKeyParts
    }

    public func setSplitKeyParts(splitKeyParts: Int64) {
    this.splitKeyParts = splitKeyParts
    }

    public func getSplitKeyThreshold(): Int64 {
    return splitKeyThreshold
    }

    public func setSplitKeyThreshold(splitKeyThreshold: Int64) {
    this.splitKeyThreshold = splitKeyThreshold
    }

    public func getSplitKeyMethod(): KMIPSplitKeyMethod {
    return splitKeyMethod
    }

    public func setSplitKeyMethod(splitKeyMethod: KMIPSplitKeyMethod) {
    this.splitKeyMethod = splitKeyMethod
    }

    public func getPrimeFieldSize(): Int64 {
    return primeFieldSize
    }

    public func setPrimeFieldSize(primeFieldSize: Int64) {
    this.primeFieldSize = primeFieldSize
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