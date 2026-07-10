// SRPTlsClient.cj — 自动翻译
// 源: org.bouncycastle.tls.SRPTlsClient
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::collection
use std::io

class SRPTlsClient {

    public func getSupportedCipherSuites(): Array<Int64> {
    return TlsUtils.getSupportedCipherSuites(getCrypto(), DEFAULT_CIPHER_SUITES)
    }

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return ProtocolVersion.TLSv12.only()
    }

    public func requireSRPServerExtension(): Bool {
    // No explicit guidance in RFC 5054; by default an (empty) extension from server is optional
    optional        return false
    }

    public func getClientExtensions(): Hashtable {
    let clientExtensions: Hashtable = TlsExtensionsUtils.ensureExtensionsInitialised(super.getClientExtensions())
    TlsSRPUtils.addSRPExtension(clientExtensions, srpIdentity.getSRPIdentity())
    return clientExtensions
    }

    public func processServerExtensions(serverExtensions: Hashtable) {
    if (!TlsUtils.hasExpectedEmptyExtensionData(serverExtensions, TlsSRPUtils.EXT_SRP,            AlertDescription.illegal_parameter))        {
            if (requireSRPServerExtension())
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
        ;
            }
    }
    super.processServerExtensions(serverExtensions)
    }

    public func getSRPIdentity(): TlsSRPIdentity {
    return srpIdentity
    }

    public func getAuthentication(): TlsAuthentication {
    // * Note: This method is not called unless a server certificate is sent, which may be the
         * case e.g. for SRP_DSS or SRP_RSA key exchange.
    // throw new TlsFatalAlert(AlertDescription.internal_error);
    }

}