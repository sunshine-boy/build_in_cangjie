// SetHostSocketFactory.cj — 自动翻译
// 源: org.bouncycastle.jsse.util.SetHostSocketFactory
// 模块: bouncycastle::jsse::util

use bouncycastle::jsse::BCSSLSocket
use javax::net::SocketFactory
use javax::net::ssl::SSLSocketFactory
use std::collection
use std::net

class SetHostSocketFactory {

    static public func getDefault(): SocketFactory {
    let sslSocketFactory: SSLSocketFactory = threadLocal.get()
    if (null != sslSocketFactory) {
        return sslSocketFactory
    }
    return SSLSocketFactory.getDefault()
    }

    public func configureSocket(s: Socket): Socket {
    if (host != null && s instanceof BCSSLSocket)        {
            BCSSLSocket ssl = (BCSSLSocket)s;

            LOG.fine("Setting host on socket: " + host);

            ssl.setHost(host) {
    }
    return s
    }

}