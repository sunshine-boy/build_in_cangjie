// PSKTlsClient.cj — 自动翻译
// 源: org.bouncycastle.tls.PSKTlsClient
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::io

class PSKTlsClient {

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return ProtocolVersion.TLSv12.only()
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

    public func getPSKIdentity(): TlsPSKIdentity {
    return pskIdentity
    }

    public func getAuthentication(): TlsAuthentication {
    // * Note: This method is not called unless a server certificate is sent, which may be the
         * case e.g. for RSA_PSK key exchange.
    // throw new TlsFatalAlert(AlertDescription.internal_error);
    }

}