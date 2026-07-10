// ProvSSLServerSocketFactory.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLServerSocketFactory
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::SSLServerSocketFactory
use std::io
use std::net

class ProvSSLServerSocketFactory {

    public func createServerSocket(): ServerSocket {
    return ProvSSLServerSocket(contextData)
    }

    public func getDefaultCipherSuites(): Array<String> {
    return contextData.getDefaultCipherSuites(false)
    }

    public func getSupportedCipherSuites(): Array<String> {
    return contextData.getSupportedCipherSuites()
    }

}