// KMIPRequestPayloadDefault.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestPayloadDefault
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier

class KMIPRequestPayloadDefault {

    public func setUniqueIdentifier(uniqueIdentifier: KMIPUniqueIdentifier) {
    this.uniqueIdentifier = uniqueIdentifier
    }

    public func getUniqueIdentifiers(): KMIPUniqueIdentifier {
    return uniqueIdentifier
    }

}