// DefaultSSLContextSpi.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.DefaultSSLContextSpi
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCryptoProvider
use javax::net::ssl::KeyManager
use javax::net::ssl::TrustManager
use std::collection
use std::security

class DefaultSSLContextSpi {

    static public func avoidCapturingException(e: Error): Error {
    // NOTE: Avoid capturing arbitrary exception into static field
    ic field        return new KeyManagementException(e.getMessage())
    }

    public func engineInit(kms: Array<KeyManager>, tms: Array<TrustManager>, sr: SecureRandom) {
    throw KeyManagementException("Default SSLContext is initialized automatically")
    }

}