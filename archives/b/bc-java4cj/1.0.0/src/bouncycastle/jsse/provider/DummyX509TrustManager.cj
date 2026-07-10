// DummyX509TrustManager.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.DummyX509TrustManager
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509ExtendedTrustManager
use javax::net::ssl::SSLEngine
use std::net
use std::security

class DummyX509TrustManager {

    public func checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    throw CertificateException("No X509TrustManager implementation available")
    }

    public func checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
    throw CertificateException("No X509TrustManager implementation available")
    }

    public func getAcceptedIssuers(): Array<X509Certificate> {
    return JsseUtils.EMPTY_X509CERTIFICATES
    }

}