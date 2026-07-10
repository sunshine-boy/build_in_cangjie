// TlsDHKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsDHKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsDHKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DH_DSS:
        case KeyExchangeAlgorithm.DH_RSA:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    this.agreementCredentials = TlsUtils.requireAgreementCredentials(serverCredentials)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    this.dhPeerCertificate = serverCertificate.getCertificateAt(0).checkUsageInRole(TlsCertificateRole.DH)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return [ClientCertificateType.dss_fixed_dh, ClientCertificateType.rsa_fixed_dh]
    }

    public func skipClientCredentials() {
    throw TlsFatalAlert(AlertDescription.unexpected_message)
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    this.agreementCredentials = TlsUtils.requireAgreementCredentials(clientCredentials)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    // * RFC 2246 7.4.7.2 If the client certificate already contains a suitable Diffie-Hellman
         * key, then Yc is implicit and does not need to be sent again. In this case, the Client Key
         * Exchange message will be sent, but will be empty.
    // 
    }

    public func processClientCertificate(clientCertificate: Certificate) {
    this.dhPeerCertificate = clientCertificate.getCertificateAt(0).checkUsageInRole(TlsCertificateRole.DH)
    }

    public func processClientKeyExchange(input: InputStream) {
    // For dss_fixed_dh and rsa_fixed_dh, the key arrived in the client certificate
    }

    public func requiresCertificateVerify(): Bool {
    return false
    }

    public func generatePreMasterSecret(): TlsSecret {
    return agreementCredentials.generateAgreement(dhPeerCertificate)
    }

}