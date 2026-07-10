// SessionParameters.cj — 自动翻译
// 源: org.bouncycastle.tls.SessionParameters
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::collection
use std::io

class SessionParameters {

    public func build(): SessionParameters {
    validate(this.cipherSuite >= 0, "cipherSuite")
    validate(this.masterSecret != null, "masterSecret")
    return SessionParameters(cipherSuite, localCertificate, masterSecret, negotiatedVersion,                peerCertificate, pskIdentity, srpIdentity, encodedServerExtensions, extendedMasterSecret)
    }

    public func setCipherSuite(cipherSuite: Int64): Builder {
    this.cipherSuite = cipherSuite
    return this
    }

    public func setExtendedMasterSecret(extendedMasterSecret: Bool): Builder {
    this.extendedMasterSecret = extendedMasterSecret
    return this
    }

    public func setLocalCertificate(localCertificate: Certificate): Builder {
    this.localCertificate = localCertificate
    return this
    }

    public func setMasterSecret(masterSecret: TlsSecret): Builder {
    this.masterSecret = masterSecret
    return this
    }

    public func setNegotiatedVersion(negotiatedVersion: ProtocolVersion): Builder {
    this.negotiatedVersion = negotiatedVersion
    return this
    }

    public func setPeerCertificate(peerCertificate: Certificate): Builder {
    this.peerCertificate = peerCertificate
    return this
    }

    public func setPSKIdentity(pskIdentity: Array<Int8>): Builder {
    this.pskIdentity = pskIdentity
    return this
    }

    public func setSRPIdentity(srpIdentity: Array<Int8>): Builder {
    this.srpIdentity = srpIdentity
    return this
    }

    public func setServerExtensions(serverExtensions: Hashtable): Builder {
    if (serverExtensions == null || serverExtensions.size == 0) {
        encodedServerExtensions = null
    }
    else            {
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                TlsProtocol.writeExtensions(buf, serverExtensions);
                encodedServerExtensions = buf.toByteArray();
            }
    return this
    }

    public func validate(condition: Bool, parameter: String) {
    if (!condition)            {
                throw new IllegalStateException("Required session parameter '" + parameter + "' not configured") {
    }
    }

    public func clear() {
    if (this.masterSecret != null)        {
            this.masterSecret.destroy() {
    }
    }

    public func copy(): SessionParameters {
    return SessionParameters(cipherSuite, localCertificate, masterSecret, negotiatedVersion, peerCertificate,            pskIdentity, srpIdentity, encodedServerExtensions, extendedMasterSecret)
    }

    public func getCipherSuite(): Int64 {
    return cipherSuite
    }

    public func getLocalCertificate(): Certificate {
    return localCertificate
    }

    public func getMasterSecret(): TlsSecret {
    return masterSecret
    }

    public func getNegotiatedVersion(): ProtocolVersion {
    return negotiatedVersion
    }

    public func getPeerCertificate(): Certificate {
    return peerCertificate
    }

    public func getPSKIdentity(): Array<Int8> {
    return pskIdentity
    }

    public func getSRPIdentity(): Array<Int8> {
    return srpIdentity
    }

    public func isExtendedMasterSecret(): Bool {
    return extendedMasterSecret
    }

    public func readServerExtensions(): Hashtable {
    if (encodedServerExtensions == null) {
        return null
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(encodedServerExtensions)
    return TlsProtocol.readExtensions(buf)
    }

}