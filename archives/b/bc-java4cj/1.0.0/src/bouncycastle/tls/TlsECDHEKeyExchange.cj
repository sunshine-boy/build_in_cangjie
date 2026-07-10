// TlsECDHEKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsECDHEKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::io::TeeInputStream
use std::io

class TlsECDHEKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.ECDHE_ECDSA:
        case KeyExchangeAlgorithm.ECDHE_RSA:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    this.serverCredentials = TlsUtils.requireSignerCredentials(serverCredentials)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    this.serverCertificate = serverCertificate.getCertificateAt(0)
    }

    public func requiresServerKeyExchange(): Bool {
    return true
    }

    public func generateServerKeyExchange(): Array<Int8> {
    let digestBuffer: DigestInputBuffer = DigestInputBuffer()
    TlsECCUtils.writeECConfig(ecConfig, digestBuffer)
    this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH()
    generateEphemeral(digestBuffer)
    TlsUtils.generateServerKeyExchangeSignature(context, serverCredentials, digestBuffer)
    return digestBuffer.toByteArray()
    }

    public func processServerKeyExchange(input: InputStream) {
    let digestBuffer: DigestInputBuffer = DigestInputBuffer()
    let teeIn: InputStream = TeeInputStream(input, digestBuffer)
    this.ecConfig = TlsECCUtils.receiveECDHConfig(context, teeIn)
    let point: Array<Int8> = TlsUtils.readOpaque8(teeIn, 1)
    TlsUtils.verifyServerKeyExchangeSignature(context, input, serverCertificate, digestBuffer)
    this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH()
    processEphemeral(point)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    // * RFC 4492 3. [...] The ECDSA_fixed_ECDH and RSA_fixed_ECDH mechanisms are usable with
         * ECDH_ECDSA and ECDH_RSA. Their use with ECDHE_ECDSA and ECDHE_RSA is prohibited because
         * the use of a long-term ECDH client key would jeopardize the forward secrecy property of
         * these algorithms.
    // return new short[]{ ClientCertificateType.dss_sign, ClientCertificateType.ecdsa_sign,
            ClientCertificateType.rsa_sign }
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    TlsUtils.requireSignerCredentials(clientCredentials)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    generateEphemeral(output)
    }

    public func processClientKeyExchange(input: InputStream) {
    let point: Array<Int8> = TlsUtils.readOpaque8(input, 1)
    processEphemeral(point)
    }

    public func generatePreMasterSecret(): TlsSecret {
    return agreement.calculateSecret()
    }

    public func generateEphemeral(output: OutputStream) {
    let point: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque8(point, output)
    }

    public func processEphemeral(point: Array<Int8>) {
    TlsECCUtils.checkPointEncoding(ecConfig.getNamedGroup(), point)
    this.agreement.receivePeerValue(point)
    }

}