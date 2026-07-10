// KMIPRequestBatchItem.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestBatchItem
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPOperation

class KMIPRequestBatchItem {

    public func getEphemeral(): Bool {
    return ephemeral
    }

    public func setEphemeral(ephemeral: Bool) {
    this.ephemeral = ephemeral
    }

    public func getUniqueBatchItemId(): Array<Int8> {
    return uniqueBatchItemId
    }

    public func setUniqueBatchItemId(uniqueBatchItemId: Array<Int8>) {
    this.uniqueBatchItemId = uniqueBatchItemId
    }

    public func getRequestPayload(): KMIPRequestPayload {
    return requestPayload
    }

    public func setRequestPayload(requestPayload: KMIPRequestPayload) {
    this.requestPayload = requestPayload
    }

    public func getMessageExtensions(): Array<KMIPMessageExtension> {
    return messageExtensions
    }

    public func setMessageExtension(extensions: Array<KMIPMessageExtension>) {
    this.messageExtensions = extensions
    // Add extension to the list
    }

}