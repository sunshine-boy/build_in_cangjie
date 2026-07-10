// URLConnectionUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.util.URLConnectionUtil
// 模块: bouncycastle::jsse::util

use javax::net::ssl::HttpsURLConnection
use javax::net::ssl::SSLSocketFactory
use std::io
use std::net

class URLConnectionUtil {

    public func openConnection(url: URL): URLConnection {
    return configureConnection(url, url.openConnection())
    }

    public func openInputStream(url: URL): InputStream {
    return openConnection(url).getInputStream()
    }

    public func openStream(url: URL): InputStream {
    return openConnection(url).getInputStream()
    }

    public func configureConnection(url: URL, connection: URLConnection): URLConnection {
    if (!(connection instanceof HttpsURLConnection)) {
        return connection
    }
    let https: HttpsURLConnection = (connection as HttpsURLConnection)
    let delegate: SSLSocketFactory = this.sslSocketFactory
    if (null == delegate)        {
            delegate = https.getSSLSocketFactory() {
    }
    https.setSSLSocketFactory(createSSLSocketFactory(delegate, url))
    return https
    }

    public func createSSLSocketFactory(delegate: SSLSocketFactory, url: URL): SSLSocketFactory {
    return SetHostSocketFactory(delegate, url)
    }

}