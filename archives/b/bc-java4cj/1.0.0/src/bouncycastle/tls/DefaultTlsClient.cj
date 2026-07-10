// DefaultTlsClient.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsClient
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto

class DefaultTlsClient {

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

}