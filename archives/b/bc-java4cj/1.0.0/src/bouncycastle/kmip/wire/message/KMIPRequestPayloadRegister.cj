// KMIPRequestPayloadRegister.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadRegister
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use bouncycastle::kmip::wire::object::KMIPObject
use std::collection

class KMIPRequestPayloadRegister {

    public func getObjectType(): KMIPObjectType {
    return objectType
    }

    public func setObjectType(objectType: KMIPObjectType) {
    this.objectType = objectType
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

    public func setObject(object: KMIPObject) {
    this.object = object
    }

    public func getObject(): KMIPObject {
    return object
    }

    public func setProtectionStorageMasks(protectionStorageMasks: Int64) {
    this.protectionStorageMasks = protectionStorageMasks
    }

}