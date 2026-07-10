// KMIPRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestMessage
// 模块: bouncycastle::kmip::wire::message

class KMIPRequestMessage {

    public func getRequestHeader(): KMIPRequestHeader {
    return requestHeader
    }

    public func getBatchItems(): Array<KMIPBatchItem> {
    return batchItems
    }

}