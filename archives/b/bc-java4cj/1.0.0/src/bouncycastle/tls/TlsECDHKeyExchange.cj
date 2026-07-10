// TlsECDHKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsECDHKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsECDHKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.ECDH_ECDSA:
        case KeyExchangeAlgorithm.ECDH_RSA:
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
    this.ecdhPeerCertificate = serverCertificate.getCertificateAt(0).checkUsageInRole(TlsCertificateRole.ECDH)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    // * RFC 4492 3. [...] The ECDSA_fixed_ECDH and RSA_fixed_ECDH mechanisms are usable with
         * ECDH_ECDSA and ECDH_RSA. Their use with ECDHE_ECDSA and ECDHE_RSA is prohibited because
         * the use of a long-term ECDH client key would jeopardize the forward secrecy property of
         * these algorithms.
    // return new short[]{ ClientCertificateType.ecdsa_fixed_ecdh, ClientCertificateType.rsa_fixed_ecdh }
    }

    public func skipClientCredentials() {
    throw TlsFatalAlert(AlertDescription.unexpected_message)
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    this.agreementCredentials = TlsUtils.requireAgreementCredentials(clientCredentials)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    // In this case, the Client Key Exchange message will be sent, but will be empty.
    }

    public func processClientCertificate(clientCertificate: Certificate) {
    this.ecdhPeerCertificate = clientCertificate.getCertificateAt(0).checkUsageInRole(TlsCertificateRole.ECDH)
    }

    public func processClientKeyExchange(input: InputStream) {
    // For ecdsa_fixed_ecdh and rsa_fixed_ecdh, the key arrived in the client certificate
    }

    public func requiresCertificateVerify(): Bool {
    return false
    }

    public func generatePreMasterSecret(): TlsSecret {
    return agreementCredentials.generateAgreement(ecdhPeerCertificate)
    }

}