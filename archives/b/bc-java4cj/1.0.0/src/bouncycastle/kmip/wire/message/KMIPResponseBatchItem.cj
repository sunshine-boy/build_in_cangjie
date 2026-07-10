// KMIPResponseBatchItem.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponseBatchItem
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPOperation
use bouncycastle::kmip::wire::enumeration::KMIPResultReason
use bouncycastle::kmip::wire::enumeration::KMIPResultStatus

class KMIPResponseBatchItem {

    public func getUniqueBatchItemID(): String {
    return uniqueBatchItemID
    }

    public func setUniqueBatchItemID(uniqueBatchItemID: String) {
    this.uniqueBatchItemID = uniqueBatchItemID
    }

    public func getResultStatus(): KMIPResultStatus {
    return resultStatus
    }

    public func setResultStatus(resultStatus: KMIPResultStatus) {
    this.resultStatus = resultStatus
    }

    public func getResultReason(): KMIPResultReason {
    return resultReason
    }

    public func setResultReason(resultReason: KMIPResultReason) {
    this.resultReason = resultReason
    }

    public func getResultMessage(): String {
    return resultMessage
    }

    public func setResultMessage(resultMessage: String) {
    this.resultMessage = resultMessage
    }

    public func getAsyncCorrelationValue(): String {
    return asyncCorrelationValue
    }

    public func setAsyncCorrelationValue(asyncCorrelationValue: String) {
    this.asyncCorrelationValue = asyncCorrelationValue
    }

    public func getResponsePayload(): KMIPResponsePayload {
    return responsePayload
    }

    public func setResponsePayload(responsePayload: KMIPResponsePayload) {
    this.responsePayload = responsePayload
    }

    public func getMessageExtension(): KMIPMessageExtension {
    return messageExtension
    }

    public func setMessageExtension(messageExtension: KMIPMessageExtension) {
    this.messageExtension = messageExtension
    }

}