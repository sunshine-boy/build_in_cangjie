// AbstractTlsPeer.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsPeer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use std::io

class for {

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return ProtocolVersion.TLSv13.downTo(ProtocolVersion.TLSv12)
    }

    public func cancel() {
    let closeHandle: TlsCloseable = this.closeHandle
    if (null != closeHandle)        {
            closeHandle.close() {
    }
    }

    public func getCrypto(): TlsCrypto {
    return crypto
    }

    public func notifyCloseHandle(closeHandle: TlsCloseable) {
    this.closeHandle = closeHandle
    }

    public func notifyHandshakeBeginning() {
    }

    public func getHandshakeTimeoutMillis(): Int64 {
    return 0
    }

    public func getHandshakeResendTimeMillis(): Int64 {
    return 1000
    }

    public func allowLegacyResumption(): Bool {
    return false
    }

    public func getMaxCertificateChainLength(): Int64 {
    return 10
    }

    public func getMaxHandshakeMessageSize(): Int64 {
    return 32768
    }

    public func getPskKeyExchangeModes(): Array<Int16> {
    return [PskKeyExchangeMode.psk_dhe_ke]
    }

    public func requiresCloseNotify(): Bool {
    return true
    }

    public func requiresExtendedMasterSecret(): Bool {
    return false
    }

    public func shouldCheckSigAlgOfPeerCerts(): Bool {
    return true
    }

    public func shouldUseExtendedMasterSecret(): Bool {
    return true
    }

    public func shouldUseExtendedPadding(): Bool {
    return false
    }

    public func shouldUseGMTUnixTime(): Bool {
    // * draft-mathewson-no-gmtunixtime-00 2. For the reasons we discuss above, we recommend that
         * TLS implementors MUST by default set the entire value the ClientHello.Random and
         * ServerHello.Random fields, including gmt_unix_time, to a cryptographically random
         * sequence.
    // return false;
    }

    public func notifySecureRenegotiation(secureRenegotiation: Bool) {
    if (!secureRenegotiation)        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    }

    public func getKeyExchangeFactory(): TlsKeyExchangeFactory {
    return DefaultTlsKeyExchangeFactory()
    }

    public func notifyAlertRaised(alertLevel: Int16, alertDescription: Int16, message: String, cause: Error) {
    }

    public func notifyAlertReceived(alertLevel: Int16, alertDescription: Int16) {
    }

    public func notifyConnectionClosed() {
    }

    public func notifyHandshakeComplete() {
    }

    public func getHeartbeat(): TlsHeartbeat {
    return null
    }

    public func getHeartbeatPolicy(): Int16 {
    return HeartbeatMode.peer_not_allowed_to_send
    }

    public func getRenegotiationPolicy(): Int64 {
    return RenegotiationPolicy.DENY
    }

}