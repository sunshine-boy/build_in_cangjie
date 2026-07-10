// SRPTlsServer.cj — 自动翻译
// 源: org.bouncycastle.tls.SRPTlsServer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::collection
use std::io

class SRPTlsServer {

    public func getDSASignerCredentials(): TlsCredentialedSigner {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getRSASignerCredentials(): TlsCredentialedSigner {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return ProtocolVersion.TLSv12.only()
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

    public func processClientExtensions(clientExtensions: Hashtable) {
    super.processClientExtensions(clientExtensions)
    this.srpIdentity = TlsSRPUtils.getSRPExtension(clientExtensions)
    }

    public func getSelectedCipherSuite(): Int64 {
    let cipherSuite: Int64 = super.getSelectedCipherSuite()
    if (TlsSRPUtils.isSRPCipherSuite(cipherSuite))        {
            if (srpIdentity != null)
            {
                this.srpLoginParameters = srpIdentityManager.getLoginParameters(srpIdentity);
            }

            if (srpLoginParameters == null)
            {
                throw new TlsFatalAlert(AlertDescription.unknown_psk_identity) {
        ;
            }
    }
    return cipherSuite
    }

    public func getCredentials(): TlsCredentials {
    let keyExchangeAlgorithm: Int64 = context.getSecurityParametersHandshake().getKeyExchangeAlgorithm()
    match (keyExchangeAlgorithm)        {
        case KeyExchangeAlgorithm.SRP:
            return null;

        case KeyExchangeAlgorithm.SRP_DSS:
            return getDSASignerCredentials();

        case KeyExchangeAlgorithm.SRP_RSA:
            return getRSASignerCredentials();

        default:
            /* Note: internal error here; selected a key exchange we don't implement! */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func getSRPLoginParameters(): TlsSRPLoginParameters {
    return srpLoginParameters
    }

}