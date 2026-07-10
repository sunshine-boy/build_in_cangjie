// KMIPBatchItem.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPBatchItem
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPOperation

class KMIPBatchItem {

    public func getOperation(): KMIPOperation {
    return operation
    }

    public func setOperation(operation: KMIPOperation) {
    this.operation = operation
    }

}