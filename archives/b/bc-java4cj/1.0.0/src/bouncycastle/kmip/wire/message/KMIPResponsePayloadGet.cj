// KMIPResponsePayloadGet.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponsePayloadGet
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use bouncycastle::kmip::wire::object::KMIPObject

class KMIPResponsePayloadGet {

    public func getObjectType(): KMIPObjectType {
    return objectType
    }

    public func setObjectType(objectType: KMIPObjectType) {
    this.objectType = objectType
    }

    public func getObject(): KMIPObject {
    return object
    }

    public func setObject(object: KMIPObject) {
    this.object = object
    }

}