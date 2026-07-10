// DefaultTlsServer.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsServer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::io

class DefaultTlsServer {

    public func getDSASignerCredentials(): TlsCredentialedSigner {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getECDSASignerCredentials(): TlsCredentialedSigner {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getRSAEncryptionCredentials(): TlsCredentialedDecryptor {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getRSASignerCredentials(): TlsCredentialedSigner {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

    public func getCredentials(): TlsCredentials {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    match (securityParameters.getKeyExchangeAlgorithm())        {
        case KeyExchangeAlgorithm.DHE_DSS:
            return getDSASignerCredentials();

        case KeyExchangeAlgorithm.ECDHE_ECDSA:
            return getECDSASignerCredentials();

        case KeyExchangeAlgorithm.DHE_RSA:
        case KeyExchangeAlgorithm.ECDHE_RSA:
            return getRSASignerCredentials();

        case KeyExchangeAlgorithm.NULL:
            throw new TlsFatalAlert(AlertDescription.internal_error,
                securityParameters.getNegotiatedVersion() + " credentials unhandled");

        case KeyExchangeAlgorithm.RSA:
            return getRSAEncryptionCredentials();

        default:
            /* Note: internal error here; selected a key exchange we don't implement! */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

}