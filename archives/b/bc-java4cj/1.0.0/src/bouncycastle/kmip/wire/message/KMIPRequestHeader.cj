// KMIPRequestHeader.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPRequestHeader
// 模块: bouncycastle::kmip::wire::message

class represents {

    public func getMaximumResponseSize(): Int64 {
    return maximumResponseSize
    }

    public func setMaximumResponseSize(maximumResponseSize: Int64) {
    this.maximumResponseSize = maximumResponseSize
    }

    public func getAsynchronousIndicator(): Bool {
    return asynchronousIndicator
    }

    public func setAsynchronousIndicator(asynchronousIndicator: Bool) {
    this.asynchronousIndicator = asynchronousIndicator
    }

    public func getAttestationCapableIndicator(): Bool {
    return attestationCapableIndicator
    }

    public func setAttestationCapableIndicator(attestationCapableIndicator: Bool) {
    this.attestationCapableIndicator = attestationCapableIndicator
    }

    public func getAuthentication(): String {
    return authentication
    }

    public func setAuthentication(authentication: String) {
    this.authentication = authentication
    }

    public func getBatchErrorContinuationOption(): String {
    return batchErrorContinuationOption
    }

    public func setBatchErrorContinuationOption(batchErrorContinuationOption: String) {
    this.batchErrorContinuationOption = batchErrorContinuationOption
    }

    public func getBatchOrderOption(): Bool {
    return batchOrderOption
    }

    public func setBatchOrderOption(batchOrderOption: Bool) {
    this.batchOrderOption = batchOrderOption
    }

}