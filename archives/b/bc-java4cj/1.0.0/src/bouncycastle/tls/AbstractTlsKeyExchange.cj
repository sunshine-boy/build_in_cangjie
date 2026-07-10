// AbstractTlsKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsKeyExchange
// 模块: bouncycastle::tls

use std::io

class for {

    public func init(context: TlsContext) {
    this.context = context
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func requiresServerKeyExchange(): Bool {
    return false
    }

    public func generateServerKeyExchange(): Array<Int8> {
    if (requiresServerKeyExchange())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return null
    }

    public func skipServerKeyExchange() {
    if (requiresServerKeyExchange())        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    }

    public func processServerKeyExchange(input: InputStream) {
    if (!requiresServerKeyExchange())        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return null
    }

    public func skipClientCredentials() {
    }

    public func processClientCertificate(clientCertificate: Certificate) {
    }

    public func processClientKeyExchange(input: InputStream) {
    // Key exchange implementation MUST support client key exchange
    exchange        throw new TlsFatalAlert(AlertDescription.internal_error)
    }

    public func requiresCertificateVerify(): Bool {
    return true
    }

}