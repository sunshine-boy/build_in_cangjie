// ImportSSLSession_8.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ImportSSLSession_8
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIServerName
use javax::net::ssl::ExtendedSSLSession
use std::collection

class ImportSSLSession_8 {

    public func getRequestedServerNames(): BCSNIServerName {
    return JsseUtils_8.importSNIServerNames(sslSession.getRequestedServerNames())
    }

}