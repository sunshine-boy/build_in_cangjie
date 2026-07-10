// KMIPNonce.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPNonce
// 模块: bouncycastle::kmip::wire::message

class KMIPNonce {

    public func getNonceID(): Array<Int8> {
    return nonceID
    }

    public func setNonceID(nonceID: Array<Int8>) {
    if (nonceID == null || nonceID.size == 0)        {
            throw new IllegalArgumentException("Nonce ID cannot be null or empty.") {
    }
    this.nonceID = nonceID
    }

    public func getNonceValue(): Array<Int8> {
    return nonceValue
    }

    public func setNonceValue(nonceValue: Array<Int8>) {
    if (nonceValue == null || nonceValue.size == 0)        {
            throw new IllegalArgumentException("Nonce Value cannot be null or empty.") {
    }
    this.nonceValue = nonceValue
    }

}