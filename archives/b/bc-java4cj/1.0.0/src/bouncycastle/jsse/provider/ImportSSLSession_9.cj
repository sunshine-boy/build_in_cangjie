// ImportSSLSession_9.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ImportSSLSession_9
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::ExtendedSSLSession
use std::collection

class ImportSSLSession_9 {

    public func getStatusResponses(): Array<Int8> {
    return sslSession.getStatusResponses()
    }

}