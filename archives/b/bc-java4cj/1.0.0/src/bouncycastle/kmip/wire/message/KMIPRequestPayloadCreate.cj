// KMIPRequestPayloadCreate.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadCreate
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use std::collection

class KMIPRequestPayloadCreate {

    public func getKMIPObjectType(): KMIPObjectType {
    return KMIPObjectType
    }

    public func setKMIPObjectType(KMIPObjectType: KMIPObjectType) {
    this.KMIPObjectType = KMIPObjectType
    }

    public func getAttributes(): Object> {
    return attributes
    }

    public func setAttributes(attributes: Object>) {
    this.attributes = attributes
    }

    public func getProtectionStorageMask(): Int64 {
    return protectionStorageMask
    }

    public func setProtectionStorageMask(protectionStorageMask: Int64) {
    this.protectionStorageMask = protectionStorageMask
    }

}