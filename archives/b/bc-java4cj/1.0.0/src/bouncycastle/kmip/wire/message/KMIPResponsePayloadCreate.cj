// KMIPResponsePayloadCreate.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponsePayloadCreate
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::enumeration::KMIPObjectType

class KMIPResponsePayloadCreate {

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

}