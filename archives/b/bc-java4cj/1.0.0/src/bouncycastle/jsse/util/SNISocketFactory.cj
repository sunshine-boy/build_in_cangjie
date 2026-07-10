// SNISocketFactory.cj — 自动翻译
// 源: org.bouncycastle.jsse.util.SNISocketFactory
// 模块: bouncycastle::jsse::util

use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCSSLParameters
use bouncycastle::jsse::BCSSLSocket
use javax::net::SocketFactory
use javax::net::ssl::SSLSocketFactory
use std::collection
use std::net

class SNISocketFactory {

    static public func getDefault(): SocketFactory {
    let sslSocketFactory: SSLSocketFactory = threadLocal.get()
    if (null != sslSocketFactory) {
        return sslSocketFactory
    }
    return SSLSocketFactory.getDefault()
    }

    public func configureSocket(s: Socket): Socket {
    if (s instanceof BCSSLSocket)        {
            BCSSLSocket ssl = (BCSSLSocket)s;

            BCSNIHostName sniHostName = getBCSNIHostName();
            if (null != sniHostName)
            {
                LOG.fine("Setting SNI on socket: " + sniHostName);

                BCSSLParameters sslParameters = new BCSSLParameters();
                sslParameters.setServerNames(Collections.<BCSNIServerName> singletonList(sniHostName));

                ssl.setParameters(sslParameters) {
        ;
            }
    }
    return s
    }

    public func getBCSNIHostName(): BCSNIHostName {
    return SNIUtil.getBCSNIHostName(url)
    }

}