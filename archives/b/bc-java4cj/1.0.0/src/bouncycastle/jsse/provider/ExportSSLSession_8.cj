// ExportSSLSession_8.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ExportSSLSession_8
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCExtendedSSLSession
use javax::net::ssl::SNIServerName
use std::collection

class ExportSSLSession_8 {

    public func getRequestedServerNames(): SNIServerName {
    return JsseUtils_8.exportSNIServerNames(sslSession.getRequestedServerNames())
    }

}