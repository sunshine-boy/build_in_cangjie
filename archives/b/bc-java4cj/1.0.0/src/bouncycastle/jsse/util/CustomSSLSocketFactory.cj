// CustomSSLSocketFactory.cj — 自动翻译
// 源: org.bouncycastle.jsse.util.CustomSSLSocketFactory
// 模块: bouncycastle::jsse::util

use javax::net::ssl::SSLSocketFactory
use std::io
use std::net

class CustomSSLSocketFactory {

    public func createSocket(): Socket {
    return configureSocket(delegate.createSocket())
    }

    public func getDefaultCipherSuites(): Array<String> {
    return delegate.getDefaultCipherSuites()
    }

    public func getSupportedCipherSuites(): Array<String> {
    return delegate.getSupportedCipherSuites()
    }

    public func configureSocket(s: Socket): Socket {
    return s
    }

}