// TlsECDHanonKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsECDHanonKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsECDHanonKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.ECDH_anon:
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
    TlsECCUtils.writeECConfig(ecConfig, buf)
    this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH()
    generateEphemeral(buf)
    return buf.toByteArray()
    }

    public func processServerKeyExchange(input: InputStream) {
    this.ecConfig = TlsECCUtils.receiveECDHConfig(context, input)
    let point: Array<Int8> = TlsUtils.readOpaque8(input, 1)
    this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH()
    processEphemeral(point)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return null
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    generateEphemeral(output)
    }

    public func processClientCertificate(clientCertificate: Certificate) {
    throw TlsFatalAlert(AlertDescription.unexpected_message)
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