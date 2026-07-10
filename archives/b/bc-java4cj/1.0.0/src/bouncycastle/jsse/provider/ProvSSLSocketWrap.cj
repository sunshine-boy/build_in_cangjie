// ProvSSLSocketWrap.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSocketWrap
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

class ProvSSLSocketWrap {

    static public func checkSocket(s: Socket): Socket {
    if (s == null)        {
            throw new NullPointerException("'s' cannot be null") {
    }
    if (!s.isConnected())        {
            throw new SocketException("'s' is not a connected socket") {
    }
    return s
    }

    public func getContextData(): ContextData {
    return contextData
    }

    public func bind(bindpoint: SocketAddress) {
    throw SocketException("Wrapped socket should already be bound")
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

    public func closeSocket() {
    if (autoClose)        {
            wrapSocket.close() {
    }
    else if (protocol != null)        {
            /*
             * TODO[jsse] If we initiated the close, we need to wait for the close_notify from the
             * peer to arrive so that the underlying socket can be used after we detach.
             */
        }
    }

    public func connect(endpoint: SocketAddress, timeout: Int64) {
    throw SocketException("Wrapped socket should already be connected")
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

    public func getChannel(): SocketChannel {
    return wrapSocket.getChannel()
    }

    public func getConnection(): BCSSLConnection {
    try        {
            handshakeIfNecessary(false);
        }
    catch (Exception e)        {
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

    public func getInetAddress(): InetAddress {
    return wrapSocket.getInetAddress()
    }

    public func getInputStream(): InputStream {
    return appDataIn
    }

    public func getKeepAlive(): Bool {
    return wrapSocket.getKeepAlive()
    }

    public func getLocalAddress(): InetAddress {
    return wrapSocket.getLocalAddress()
    }

    public func getLocalPort(): Int64 {
    return wrapSocket.getLocalPort()
    }

    public func getLocalSocketAddress(): SocketAddress {
    return wrapSocket.getLocalSocketAddress()
    }

    public func getNeedClientAuth(): Bool {
    return sslParameters.getNeedClientAuth()
    }

    public func getOutputStream(): OutputStream {
    return appDataOut
    }

    public func getPort(): Int64 {
    return wrapSocket.getPort()
    }

    public func getReceiveBufferSize(): Int64 {
    return wrapSocket.getReceiveBufferSize()
    }

    public func getRemoteSocketAddress(): SocketAddress {
    return wrapSocket.getRemoteSocketAddress()
    }

    public func getReuseAddress(): Bool {
    return wrapSocket.getReuseAddress()
    }

    public func getSendBufferSize(): Int64 {
    return wrapSocket.getSendBufferSize()
    }

    public func getSession(): SSLSession {
    return getSessionImpl().getExportSSLSession()
    }

    public func getSoLinger(): Int64 {
    return wrapSocket.getSoLinger()
    }

    public func getSoTimeout(): Int64 {
    return wrapSocket.getSoTimeout()
    }

    public func getParameters(): BCSSLParameters {
    return SSLParametersUtil.getParameters(sslParameters)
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

    public func getTcpNoDelay(): Bool {
    return wrapSocket.getTcpNoDelay()
    }

    public func getTrafficClass(): Int64 {
    return wrapSocket.getTrafficClass()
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

    public func isBound(): Bool {
    return wrapSocket.isBound()
    }

    public func isConnected(): Bool {
    return wrapSocket.isConnected()
    }

    public func isClosed(): Bool {
    return protocol != null && protocol.isClosed()
    }

    public func isInputShutdown(): Bool {
    return wrapSocket.isInputShutdown()
    }

    public func isOutputShutdown(): Bool {
    return wrapSocket.isOutputShutdown()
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

    public func setKeepAlive(on: Bool) {
    wrapSocket.setKeepAlive(on)
    }

    public func setNeedClientAuth(need: Bool) {
    sslParameters.setNeedClientAuth(need)
    }

    public func setParameters(parameters: BCSSLParameters) {
    SSLParametersUtil.setParameters(this.sslParameters, parameters)
    }

    public func setPerformancePreferences(connectionTime: Int64, latency: Int64, bandwidth: Int64) {
    wrapSocket.setPerformancePreferences(connectionTime, latency, bandwidth)
    }

    public func setReceiveBufferSize(size: Int64) {
    wrapSocket.setReceiveBufferSize(size)
    }

    public func setReuseAddress(on: Bool) {
    wrapSocket.setReuseAddress(on)
    }

    public func setSendBufferSize(size: Int64) {
    wrapSocket.setSendBufferSize(size)
    }

    public func setSoLinger(on: Bool, linger: Int64) {
    wrapSocket.setSoLinger(on, linger)
    }

    public func setSoTimeout(timeout: Int64) {
    wrapSocket.setSoTimeout(timeout)
    }

    public func setSSLParameters(sslParameters: SSLParameters) {
    SSLParametersUtil.setSSLParameters(this.sslParameters, sslParameters)
    }

    public func setTcpNoDelay(on: Bool) {
    wrapSocket.setTcpNoDelay(on)
    }

    public func setTrafficClass(tc: Int64) {
    wrapSocket.setTrafficClass(tc)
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
    wrapSocket.shutdownInput()
    }

    public func shutdownOutput() {
    wrapSocket.shutdownOutput()
    }

    public func startHandshake() {
    startHandshake(true)
    }

    public func toString(): String {
    // TODO[jsse] Proper toString for sockets
    sockets        return wrapSocket.toString()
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

    public func available(): Int64 {
    synchronized (ProvSSLSocketWrap.this)            {
                return protocol == null
                    ?   0
                    :   protocol.applicationDataAvailable();
            }
    }

    public func read(): Int64 {
    handshakeIfNecessary(true)
    let buf: Array<Int8> = Array<Int8>(1)
    let ret: Int64 = protocol.readApplicationData(buf, 0, 1)
    return (if(ret < 1) { -1 } else { buf[0] & 0xFF })
    }

    public func write(b: Int64) {
    write(new byte[]{ (byte)b }
    , 0, 1)
    }

}