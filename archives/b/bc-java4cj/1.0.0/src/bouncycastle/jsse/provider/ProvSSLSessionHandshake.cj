// ProvSSLSessionHandshake.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSessionHandshake
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIServerName
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::ServerName
use std::collection

class ProvSSLSessionHandshake {

    public func getCipherSuiteTLS(): Int64 {
    return securityParameters.getCipherSuite()
    }

    public func getIDArray(): Array<Int8> {
    return securityParameters.getSessionID()
    }

    public func getJsseSecurityParameters(): JsseSecurityParameters {
    return jsseSecurityParameters
    }

    public func getJsseSessionParameters(): JsseSessionParameters {
    return null
    }

    public func getLastAccessedTime(): Int64 {
    return getCreationTime()
    }

    public func getLocalSupportedSignatureAlgorithms(): Array<String> {
    return jsseSecurityParameters.signatureSchemes.getLocalJcaSignatureAlgorithms()
    }

    public func getLocalSupportedSignatureAlgorithmsBC(): Array<String> {
    return jsseSecurityParameters.signatureSchemes.getLocalJcaSignatureAlgorithmsBC()
    }

    public func getPeerSupportedSignatureAlgorithms(): Array<String> {
    return jsseSecurityParameters.signatureSchemes.getPeerJcaSignatureAlgorithms()
    }

    public func getPeerSupportedSignatureAlgorithmsBC(): Array<String> {
    return jsseSecurityParameters.signatureSchemes.getPeerJcaSignatureAlgorithmsBC()
    }

    public func getProtocolTLS(): ProtocolVersion {
    return securityParameters.getNegotiatedVersion()
    }

    public func getRequestedServerNames(): BCSNIServerName {
    @SuppressWarnings("unchecked")        Vector<ServerName> clientServerNames = securityParameters.getClientServerNames()
    return JsseUtils.convertSNIServerNames(clientServerNames)
    }

    public func getStatusResponses(): Array<Int8> {
    let statusResponses: Array<Int8> = jsseSecurityParameters.statusResponses
    if (null == statusResponses || statusResponses.size == 0)        {
            return Collections.emptyList() {
    }
    let result: Array<Int8> = ArrayList(statusResponses.size)
    for (statusResponse in statusResponses) {
        result.append(statusResponse.clone())
    }
    return Collections.unmodifiableList(result)
    }

    public func invalidateTLS() {
    }

}