// ImportSSLSession_7.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ImportSSLSession_7
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::jsse::BCSNIServerName
use javax::net::ssl::ExtendedSSLSession
use javax::net::ssl::SSLPeerUnverifiedException
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSessionContext
use std::collection
use std::security

class ImportSSLSession_7 {

    public func unwrap(): SSLSession {
    return sslSession
    }

    public func equals(obj: Any): Bool {
    return null != obj && obj == sslSession
    }

    public func getApplicationBufferSize(): Int64 {
    return sslSession.getApplicationBufferSize()
    }

    public func getCipherSuite(): String {
    return sslSession.getCipherSuite()
    }

    public func getCreationTime(): Int64 {
    return sslSession.getCreationTime()
    }

    public func getId(): Array<Int8> {
    return sslSession.getId()
    }

    public func getLastAccessedTime(): Int64 {
    return sslSession.getLastAccessedTime()
    }

    public func getLocalCertificates(): Array<Certificate> {
    return sslSession.getLocalCertificates()
    }

    public func getLocalPrincipal(): Principal {
    return sslSession.getLocalPrincipal()
    }

    public func getLocalSupportedSignatureAlgorithms(): Array<String> {
    return sslSession.getLocalSupportedSignatureAlgorithms()
    }

    public func getPacketBufferSize(): Int64 {
    return sslSession.getPacketBufferSize()
    }

    public func getPeerCertificates(): Array<Certificate> {
    return sslSession.getPeerCertificates()
    }

    public func getPeerHost(): String {
    return sslSession.getPeerHost()
    }

    public func getPeerPort(): Int64 {
    return sslSession.getPeerPort()
    }

    public func getPeerPrincipal(): Principal {
    return sslSession.getPeerPrincipal()
    }

    public func getPeerSupportedSignatureAlgorithms(): Array<String> {
    return sslSession.getPeerSupportedSignatureAlgorithms()
    }

    public func getProtocol(): String {
    return sslSession.getProtocol()
    }

    public func getRequestedServerNames(): BCSNIServerName {
    return Collections.emptyList()
    }

    public func getSessionContext(): SSLSessionContext {
    return sslSession.getSessionContext()
    }

    public func getValue(name: String): Any {
    return sslSession.getValue(name)
    }

    public func getValueNames(): Array<String> {
    return sslSession.getValueNames()
    }

    public func hashCode(): Int64 {
    return sslSession.hash()
    }

    public func invalidate() {
    sslSession.invalidate()
    }

    public func isFipsMode(): Bool {
    let sessionContext: SSLSessionContext = getSessionContext()
    if (sessionContext instanceof ProvSSLSessionContext)        {
            return ((ProvSSLSessionContext)sessionContext).getContextData().isFipsMode() {
    }
    return false
    }

    public func isValid(): Bool {
    return sslSession.isValid()
    }

    public func putValue(name: String, value: Any) {
    sslSession.putValue(name, value)
    }

    public func removeValue(name: String) {
    sslSession.removeValue(name)
    }

    public func toString(): String {
    return sslSession.toString()
    }

}