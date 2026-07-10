// ProvSSLSocketFactory.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSocketFactory
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::SSLSocketFactory
use std::io
use std::net

class ProvSSLSocketFactory {

    public func createSocket(): Socket {
    return SSLSocketUtil.create(contextData)
    }

    public func getDefaultCipherSuites(): Array<String> {
    return contextData.getDefaultCipherSuites(true)
    }

    public func getSupportedCipherSuites(): Array<String> {
    return contextData.getSupportedCipherSuites()
    }

}