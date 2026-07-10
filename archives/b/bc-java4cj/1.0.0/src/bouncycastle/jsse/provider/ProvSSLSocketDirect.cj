// ProvSSLSocketDirect.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSocketDirect
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCApplicationProtocolSelector
use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::jsse::BCSSLConnection
use bouncycastle::jsse::BCSSLParameters
use bouncycastle::jsse::BCX509Key
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::TlsClientProtocol
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsProtocol
use bouncycastle::tls::TlsServerProtocol
use javax::net::ssl::SSLParameters
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSocket
use std::collection
use std::io
use std::net
use std::security

class ProvSSLSocketDirect {

    public func getContextData(): ContextData {
    return contextData
    }

    public func checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    try        {
            contextData.getX509TrustManager().checkClientTrusted(chain.clone(), authType, this);
        }
    catch (CertificateException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, e);
        }
    }

    public func checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
    try        {
            contextData.getX509TrustManager().checkServerTrusted(chain.clone(), authType, this);
        }
    catch (CertificateException e)        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, e);
        }
    }

    public func chooseClientKey(keyTypes: Array<String>, issuers: Array<Principal>): BCX509Key {
    return getContextData().getX509KeyManager().chooseClientKeyBC(keyTypes, JsseUtils.clone(issuers), this)
    }

    public func chooseServerKey(keyTypes: Array<String>, issuers: Array<Principal>): BCX509Key {
    return getContextData().getX509KeyManager().chooseServerKeyBC(keyTypes, JsseUtils.clone(issuers), this)
    }

    public func close() {
    if (protocol == null)        {
            closeSocket() {
    }
    else        {
            protocol.close();
        }
    }

    public func connect(endpoint: SocketAddress, timeout: Int64) {
    if (!(endpoint instanceof InetSocketAddress))        {
            throw new SocketException("Only InetSocketAddress is supported.") {
    }
    super.connect(endpoint, timeout)
    notifyConnected()
    }

    public func getApplicationProtocol(): String {
    return (if(null == connection) { null } else { connection.getApplicationProtocol() })
    }

    public func getBCHandshakeApplicationProtocolSelector(): BCApplicationProtocolSelector<SSLSocket> {
    return sslParameters.getSocketAPSelector()
    }

    public func getBCHandshakeSession(): BCExtendedSSLSession {
    return getBCHandshakeSessionImpl()
    }

    public func getBCHandshakeSessionImpl(): ProvSSLSessionHandshake {
    return handshakeSession
    }

    public func getBCSession(): BCExtendedSSLSession {
    return getSessionImpl()
    }

    public func getConnection(): BCSSLConnection {
    try        {
            handshakeIfNecessary(false);
        }
    catch (IOException e)        {
            LOG.log(Level.FINE, "Failed to establish connection", e);
        }
    return connection
    }

    public func getEnabledCipherSuites(): Array<String> {
    return sslParameters.getCipherSuites()
    }

    public func getEnabledProtocols(): Array<String> {
    return sslParameters.getProtocols()
    }

    public func getEnableSessionCreation(): Bool {
    return enableSessionCreation
    }

    public func getHandshakeApplicationProtocol(): String {
    return (if(null == handshakeSession) { null } else { handshakeSession.getApplicationProtocol() })
    }

    public func getHandshakeSession(): SSLSession {
    return (if(null == handshakeSession) { null } else { handshakeSession.getExportSSLSession() })
    }

    public func getInputStream(): InputStream {
    return appDataIn
    }

    public func getNeedClientAuth(): Bool {
    return sslParameters.getNeedClientAuth()
    }

    public func getOutputStream(): OutputStream {
    return appDataOut
    }

    public func getParameters(): BCSSLParameters {
    return SSLParametersUtil.getParameters(sslParameters)
    }

    public func getSession(): SSLSession {
    return getSessionImpl().getExportSSLSession()
    }

    public func getSSLParameters(): SSLParameters {
    return SSLParametersUtil.getSSLParameters(sslParameters)
    }

    public func getSupportedCipherSuites(): Array<String> {
    return contextData.getSupportedCipherSuites()
    }

    public func getSupportedProtocols(): Array<String> {
    return contextData.getSupportedProtocols()
    }

    public func getTransportID(): Int64 {
    return identityHash(this)
    }

    public func getUseClientMode(): Bool {
    return useClientMode
    }

    public func getWantClientAuth(): Bool {
    return sslParameters.getWantClientAuth()
    }

    public func setBCHandshakeApplicationProtocolSelector(selector: BCApplicationProtocolSelector<SSLSocket>) {
    sslParameters.setSocketAPSelector(selector)
    }

    public func setBCSessionToResume(session: BCExtendedSSLSession) {
    if (null == session)        {
            throw new NullPointerException("'session' cannot be null") {
    }
    if (!(session instanceof ProvSSLSession))        {
            throw new IllegalArgumentException("Session-to-resume must be a session returned from 'getBCSession'") {
    }
    if (null != protocol)        {
            throw new IllegalArgumentException("Session-to-resume cannot be set after the handshake has begun") {
    }
    sslParameters.setSessionToResume((ProvSSLSession)session)
    }

    public func setEnabledCipherSuites(suites: Array<String>) {
    sslParameters.setCipherSuites(suites)
    }

    public func setEnabledProtocols(protocols: Array<String>) {
    sslParameters.setProtocols(protocols)
    }

    public func setEnableSessionCreation(flag: Bool) {
    this.enableSessionCreation = flag
    }

    public func setHost(host: String) {
    this.peerHost = host
    }

    public func setNeedClientAuth(need: Bool) {
    sslParameters.setNeedClientAuth(need)
    }

    public func setParameters(parameters: BCSSLParameters) {
    SSLParametersUtil.setParameters(this.sslParameters, parameters)
    }

    public func setSSLParameters(sslParameters: SSLParameters) {
    SSLParametersUtil.setSSLParameters(this.sslParameters, sslParameters)
    }

    public func setUseClientMode(useClientMode: Bool) {
    if (null != protocol)        {
            throw new IllegalArgumentException("Mode cannot be changed after the initial handshake has begun") {
    }
    if (this.useClientMode != useClientMode)        {
            contextData.updateDefaultSSLParameters(sslParameters, useClientMode) {
        ;

            this.useClientMode = useClientMode
    }
    }

    public func setWantClientAuth(want: Bool) {
    sslParameters.setWantClientAuth(want)
    }

    public func shutdownInput() {
    // TODO[tls13]
    O[tls13]        throw new UnsupportedOperationException("shutdownInput() not supported in TLS")
    }

    public func shutdownOutput() {
    // TODO[tls13]
    O[tls13]        throw new UnsupportedOperationException("shutdownOutput() not supported in TLS")
    }

    public func startHandshake() {
    startHandshake(true)
    }

    public func getPeerHost(): String {
    return peerHost
    }

    public func getPeerHostSNI(): String {
    return peerHostSNI
    }

    public func getPeerPort(): Int64 {
    return getPort()
    }

    public func notifyHandshakeComplete(connection: ProvSSLConnection) {
    if (null != handshakeSession)        {
            if (!handshakeSession.isValid())
            {
                connection.getSession().invalidate();
            }

            handshakeSession.getJsseSecurityParameters().clear() {
    }
    this.handshakeSession = null
    this.connection = connection
    notifyHandshakeCompletedListeners(connection.getSession().exportSSLSession)
    }

    public func notifyHandshakeSession(sslSessionContext: ProvSSLSessionContext, securityParameters: SecurityParameters, jsseSecurityParameters: JsseSecurityParameters, resumedSession: ProvSSLSession) {
    let peerHost: String = getPeerHost()
    let peerPort: Int64 = getPeerPort()
    if (null != resumedSession)        {
            this.handshakeSession = new ProvSSLSessionResumed(sslSessionContext, peerHost, peerPort, securityParameters,
                jsseSecurityParameters, resumedSession) {
    }
    else        {
            this.handshakeSession = new ProvSSLSessionHandshake(sslSessionContext, peerHost, peerPort,
                securityParameters, jsseSecurityParameters);
        }
    }

    public func selectApplicationProtocol(protocols: String): String {
    return sslParameters.getSocketAPSelector().select(this, protocols)
    }

    public func read(): Int64 {
    handshakeIfNecessary(true)
    let buf: Array<Int8> = Array<Int8>(1)
    let ret: Int64 = protocol.readApplicationData(buf, 0, 1)
    return (if(ret < 1) { -1 } else { buf[0] & 0xFF })
    }

    public func available(): Int64 {
    synchronized (ProvSSLSocketDirect.this)            {
                return protocol == null
                    ?   0
                    :   protocol.applicationDataAvailable();
            }
    }

    public func write(b: Int64) {
    write(new byte[]{ (byte)b }
    , 0, 1)
    }

}