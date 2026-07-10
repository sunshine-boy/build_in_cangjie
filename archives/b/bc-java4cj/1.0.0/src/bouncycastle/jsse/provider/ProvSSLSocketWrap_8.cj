// ProvSSLSocketWrap_8.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSocketWrap_8
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::SSLSocket
use std::collection
use std::io
use std::net

class ProvSSLSocketWrap_8 {

    public func setHandshakeApplicationProtocolSelector(selector: String>) {
    sslParameters.setSocketAPSelector(JsseUtils_8.importAPSelector(selector))
    }

}