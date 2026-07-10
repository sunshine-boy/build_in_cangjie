// TlsDHEKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsDHEKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::io::TeeInputStream
use std::io

class TlsDHEKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DHE_DSS:
        case KeyExchangeAlgorithm.DHE_RSA:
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
    TlsDHUtils.writeDHConfig(dhConfig, digestBuffer)
    this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH()
    let y: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque16(y, digestBuffer)
    TlsUtils.generateServerKeyExchangeSignature(context, serverCredentials, digestBuffer)
    return digestBuffer.toByteArray()
    }

    public func processServerKeyExchange(input: InputStream) {
    let digestBuffer: DigestInputBuffer = DigestInputBuffer()
    let teeIn: InputStream = TeeInputStream(input, digestBuffer)
    this.dhConfig = TlsDHUtils.receiveDHConfig(context, dhGroupVerifier, teeIn)
    let y: Array<Int8> = TlsUtils.readOpaque16(teeIn, 1)
    TlsUtils.verifyServerKeyExchangeSignature(context, input, serverCertificate, digestBuffer)
    this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH()
    agreement.receivePeerValue(y)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return new short[]{ ClientCertificateType.dss_sign, ClientCertificateType.ecdsa_sign,
            ClientCertificateType.rsa_sign }
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    TlsUtils.requireSignerCredentials(clientCredentials)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    let y: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque16(y, output)
    }

    public func processClientKeyExchange(input: InputStream) {
    agreement.receivePeerValue(TlsUtils.readOpaque16(input, 1))
    }

    public func generatePreMasterSecret(): TlsSecret {
    return agreement.calculateSecret()
    }

}