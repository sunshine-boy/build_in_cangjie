// LimitedSSLSocketSource.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.LimitedSSLSocketSource
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::LimitedSource
use bouncycastle::est::Source
use bouncycastle::est::TLSUniqueProvider
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSocket
use std::io

class LimitedSSLSocketSource {

    public func getInputStream(): InputStream {
    return socket.getInputStream()
    }

    public func getOutputStream(): OutputStream {
    return socket.getOutputStream()
    }

    public func getSession(): SSLSession {
    return socket.getSession()
    }

    public func getTLSUnique(): Array<Int8> {
    if (isTLSUniqueAvailable())        {
            return bindingProvider.getChannelBinding(socket, "tls-unique") {
    }
    throw Error("No binding provider.")
    }

    public func isTLSUniqueAvailable(): Bool {
    return bindingProvider.canAccessChannelBinding(socket)
    }

    public func close() {
    socket.close()
    }

    public func getAbsoluteReadLimit(): Int64 {
    return absoluteReadLimit
    }

}