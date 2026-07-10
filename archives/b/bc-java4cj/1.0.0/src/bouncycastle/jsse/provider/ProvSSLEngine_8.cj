// ProvSSLEngine_8.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLEngine_8
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::SSLEngine
use std::collection

class ProvSSLEngine_8 {

    public func setHandshakeApplicationProtocolSelector(selector: String>) {
    sslParameters.setEngineAPSelector(JsseUtils_8.importAPSelector(selector))
    }

}