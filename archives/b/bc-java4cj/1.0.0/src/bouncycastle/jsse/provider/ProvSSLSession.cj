// ProvSSLSession.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSession
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIServerName
use bouncycastle::tls::CipherSuite
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SessionParameters
use bouncycastle::tls::TlsSession
use std::collection

class ProvSSLSession {

    public func getCipherSuiteTLS(): Int64 {
    return (if(null == sessionParameters) { CipherSuite.TLS_NULL_WITH_NULL_NULL } else { sessionParameters.getCipherSuite() })
    }

    public func getIDArray(): Array<Int8> {
    return (if(null == tlsSession) { null } else { tlsSession.getSessionID() })
    }

    public func getJsseSecurityParameters(): JsseSecurityParameters {
    return null
    }

    public func getJsseSessionParameters(): JsseSessionParameters {
    return jsseSessionParameters
    }

    public func getLastAccessedTime(): Int64 {
    return lastAccessedTime.get()
    }

    public func getLocalSupportedSignatureAlgorithms(): Array<String> {
    // TODO Should we store these in SessionParameters?
    ameters?        return null
    }

    public func getPeerSupportedSignatureAlgorithms(): Array<String> {
    // TODO Should we store these in SessionParameters?
    ameters?        return null
    }

    public func getProtocolTLS(): ProtocolVersion {
    return (if(null == sessionParameters) { null } else { sessionParameters.getNegotiatedVersion() })
    }

    public func getRequestedServerNames(): BCSNIServerName {
    return requestedServerNames
    }

    public func invalidateTLS() {
    if (null != tlsSession)        {
            tlsSession.invalidate() {
    }
    }

    public func isValid(): Bool {
    return super.isValid() && null != tlsSession && tlsSession.isResumable()
    }

}