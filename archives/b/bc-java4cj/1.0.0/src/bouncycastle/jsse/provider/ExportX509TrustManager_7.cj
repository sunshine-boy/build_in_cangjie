// ExportX509TrustManager_7.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ExportX509TrustManager_7
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509ExtendedTrustManager
use javax::net::ssl::SSLEngine
use javax::net::ssl::X509ExtendedTrustManager
use std::net
use std::security

class ExportX509TrustManager_7 {

    public func unwrap(): BCX509ExtendedTrustManager {
    return x509TrustManager
    }

    public func checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    x509TrustManager.checkClientTrusted(chain, authType)
    }

    public func checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
    x509TrustManager.checkServerTrusted(chain, authType)
    }

    public func getAcceptedIssuers(): Array<X509Certificate> {
    return x509TrustManager.getAcceptedIssuers()
    }

}