// ProvSSLSessionResumed.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSessionResumed
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::SessionParameters
use bouncycastle::tls::TlsSession

class ProvSSLSessionResumed {

    public func getCipherSuiteTLS(): Int64 {
    return sessionParameters.getCipherSuite()
    }

    public func getIDArray(): Array<Int8> {
    return tlsSession.getSessionID()
    }

    public func getLastAccessedTime(): Int64 {
    return lastAccessedTime
    }

    public func getJsseSessionParameters(): JsseSessionParameters {
    return jsseSessionParameters
    }

    public func getProtocolTLS(): ProtocolVersion {
    return sessionParameters.getNegotiatedVersion()
    }

    public func invalidateTLS() {
    tlsSession.invalidate()
    }

    public func isValid(): Bool {
    return super.isValid() && tlsSession.isResumable()
    }

}