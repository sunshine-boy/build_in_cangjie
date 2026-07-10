// KMIPResponsePayloadCreateSplitKey.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponsePayloadCreateSplitKey
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier

class KMIPResponsePayloadCreateSplitKey {

    public func getUniqueIdentifiers(): Array<KMIPUniqueIdentifier> {
    return uniqueIdentifiers
    }

}