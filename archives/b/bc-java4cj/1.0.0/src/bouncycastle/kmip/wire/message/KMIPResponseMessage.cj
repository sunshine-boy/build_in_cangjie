// KMIPResponseMessage.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponseMessage
// 模块: bouncycastle::kmip::wire::message

class KMIPResponseMessage {

    public func getResponseHeader(): KMIPResponseHeader {
    return responseHeader
    }

    public func getBatchItems(): Array<KMIPBatchItem> {
    return batchItems
    }

}