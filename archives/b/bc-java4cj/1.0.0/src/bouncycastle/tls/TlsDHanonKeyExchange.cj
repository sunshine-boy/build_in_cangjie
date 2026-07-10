// TlsDHanonKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsDHanonKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsDHanonKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DH_anon:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    throw TlsFatalAlert(AlertDescription.unexpected_message)
    }

    public func requiresServerKeyExchange(): Bool {
    return true
    }

    public func generateServerKeyExchange(): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    TlsDHUtils.writeDHConfig(dhConfig, buf)
    this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH()
    let y: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque16(y, buf)
    return buf.toByteArray()
    }

    public func processServerKeyExchange(input: InputStream) {
    this.dhConfig = TlsDHUtils.receiveDHConfig(context, dhGroupVerifier, input)
    let y: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH()
    agreement.receivePeerValue(y)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return null
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    let y: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque16(y, output)
    }

    public func processClientCertificate(clientCertificate: Certificate) {
    throw TlsFatalAlert(AlertDescription.unexpected_message)
    }

    public func processClientKeyExchange(input: InputStream) {
    let y: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    agreement.receivePeerValue(y)
    }

    public func generatePreMasterSecret(): TlsSecret {
    return agreement.calculateSecret()
    }

}