// PSKTlsServer.cj — 自动翻译
// 源: org.bouncycastle.tls.PSKTlsServer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::io

class PSKTlsServer {

    public func getRSAEncryptionCredentials(): TlsCredentialedDecryptor {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return ProtocolVersion.TLSv12.only()
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

    public func getCredentials(): TlsCredentials {
    let keyExchangeAlgorithm: Int64 = context.getSecurityParametersHandshake().getKeyExchangeAlgorithm()
    match (keyExchangeAlgorithm)        {
        case KeyExchangeAlgorithm.DHE_PSK:
        case KeyExchangeAlgorithm.ECDHE_PSK:
        case KeyExchangeAlgorithm.PSK:
            return null;

        case KeyExchangeAlgorithm.RSA_PSK:
            return getRSAEncryptionCredentials();

        default:
            /* Note: internal error here; selected a key exchange we don't implement! */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func getPSKIdentityManager(): TlsPSKIdentityManager {
    return pskIdentityManager
    }

}