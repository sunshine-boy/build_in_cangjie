// KMIPHeader.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPHeader
// 模块: bouncycastle::kmip::wire::message

use bouncycastle::kmip::wire::enumeration::KMIPAttestationType
use std::collection

class KMIPHeader {

    public func getProtocolVersion(): KMIPProtocolVersion {
    return protocolVersion
    }

    public func setProtocolVersion(protocolVersion: KMIPProtocolVersion) {
    this.protocolVersion = protocolVersion
    }

    public func getBatchCount(): Int64 {
    return batchCount
    }

    public func setBatchCount(batchCount: Int64) {
    this.batchCount = batchCount
    }

    public func getClientCorrelationValue(): String {
    return clientCorrelationValue
    }

    public func setClientCorrelationValue(clientCorrelationValue: String) {
    this.clientCorrelationValue = clientCorrelationValue
    }

    public func getServerCorrelationValue(): String {
    return serverCorrelationValue
    }

    public func setServerCorrelationValue(serverCorrelationValue: String) {
    this.serverCorrelationValue = serverCorrelationValue
    }

    public func getTimeStamp(): Date {
    return timeStamp
    }

    public func setTimeStamp(timeStamp: Date) {
    this.timeStamp = timeStamp
    }

    public func getAttestationType(): Array<KMIPAttestationType> {
    return attestationType
    }

    public func setAttestationType(attestationType: Array<KMIPAttestationType>) {
    this.attestationType = attestationType
    }

}