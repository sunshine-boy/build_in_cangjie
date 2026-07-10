// KMIPResponsePayloadDefault.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponsePayloadDefault
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier

class KMIPResponsePayloadDefault {

    public func getUniqueIdentifiers(): KMIPUniqueIdentifier {
    return uniqueIdentifier
    }

}