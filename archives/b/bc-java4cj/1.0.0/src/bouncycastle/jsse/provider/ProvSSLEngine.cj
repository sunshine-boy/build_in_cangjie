// ProvSSLEngine.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLEngine
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCApplicationProtocolSelector
use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::jsse::BCSSLConnection
use bouncycastle::jsse::BCSSLEngine
use bouncycastle::jsse::BCSSLParameters
use bouncycastle::jsse::BCX509Key
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::RecordFormat
use bouncycastle::tls::RecordPreview
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::TlsClientProtocol
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsProtocol
use bouncycastle::tls::TlsServerProtocol
use javax::net::ssl::SSLEngine
use javax::net::ssl::SSLEngineResult
use javax::net::ssl::SSLEngineResult::HandshakeStatus
use javax::net::ssl::SSLEngineResult::Status
use javax::net::ssl::SSLException
use javax::net::ssl::SSLParameters
use javax::net::ssl::SSLSession
use std::collection
use std::io
use std::security

class ProvSSLEngine {

    public func getContextData(): ContextData {
    return contextData
    }

    public func beginHandshake() {
    if (!useClientModeSet)        {
            throw new IllegalStateException("Client/Server mode must be set before the handshake can begin") {
    }
    if (closedEarly)        {
            throw new SSLException("Connection is already closed") {
    }
    if (initialHandshakeBegun)        {
            throw new UnsupportedOperationException("Renegotiation not supported") {
    }
    this.initialHandshakeBegun = true
    try        {
            if (this.useClientMode)
            {
                TlsClientProtocol clientProtocol = new TlsClientProtocol();
                this.protocol = clientProtocol;

                ProvTlsClient client = new ProvTlsClient(this, sslParameters);
                this.protocolPeer = client;

                clientProtocol.connect(client);
            }
            else
            {
                TlsServerProtocol serverProtocol = new TlsServerProtocol();
                this.protocol = serverProtocol;

                ProvTlsServer server = new ProvTlsServer(this, sslParameters);
                this.protocolPeer = server;

                serverProtocol.accept(server);
            }
        }
    catch (SSLException e)        {
            throw e;
        }
    catch (IOException e)        {
            throw new SSLException(e);
        }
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
    return getContextData().getX509KeyManager().chooseEngineClientKeyBC(keyTypes, JsseUtils.clone(issuers), this)
    }

    public func chooseServerKey(keyTypes: Array<String>, issuers: Array<Principal>): BCX509Key {
    return getContextData().getX509KeyManager().chooseEngineServerKeyBC(keyTypes, JsseUtils.clone(issuers), this)
    }

    public func closeInbound() {
    if (closedEarly) {
        // SSLEngine already closed before any handshake attempted
    }
    else if (null == protocol)        {
            this.closedEarly = true;
        }
    else        {
            try
            {
                protocol.closeInput();
            }
            catch (IOException e)
            {
                throw new SSLException(e);
            }
        }
    }

    public func closeOutbound() {
    if (closedEarly) {
        // SSLEngine already closed before any handshake attempted
    }
    else if (null == protocol)        {
            this.closedEarly = true;
        }
    else        {
            try
            {
                protocol.close();
            }
            catch (IOException e)
            {
                LOG.log(Level.WARNING, "Failed to close outbound", e);
            }
        }
    }

    public func getApplicationProtocol(): String {
    return (if(null == connection) { null } else { connection.getApplicationProtocol() })
    }

    public func getBCHandshakeApplicationProtocolSelector(): BCApplicationProtocolSelector<SSLEngine> {
    return sslParameters.getEngineAPSelector()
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
    return connection
    }

    public func getDelegatedTask(): Runnable {
    return null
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

    public func getNeedClientAuth(): Bool {
    return sslParameters.getNeedClientAuth()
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

    public func isInboundDone(): Bool {
    return closedEarly || (null != protocol && protocol.isClosed())
    }

    public func isOutboundDone(): Bool {
    return closedEarly || (null != protocol && protocol.isClosed() && protocol.getAvailableOutputBytes() < 1)
    }

    public func setBCHandshakeApplicationProtocolSelector(selector: BCApplicationProtocolSelector<SSLEngine>) {
    sslParameters.setEngineAPSelector(selector)
    }

    public func setBCSessionToResume(session: BCExtendedSSLSession) {
    if (null == session)        {
            throw new NullPointerException("'session' cannot be null") {
    }
    if (!(session instanceof ProvSSLSession))        {
            throw new IllegalArgumentException("Session-to-resume must be a session returned from 'getBCSession'") {
    }
    if (initialHandshakeBegun)        {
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
    if (initialHandshakeBegun)        {
            throw new IllegalArgumentException("Client/Server mode cannot be changed after the handshake has begun") {
    }
    if (this.useClientMode != useClientMode)        {
            contextData.updateDefaultSSLParameters(sslParameters, useClientMode) {
        ;

            this.useClientMode = useClientMode
    }
    this.useClientModeSet = true
    }

    public func setWantClientAuth(want: Bool) {
    sslParameters.setWantClientAuth(want)
    }

    public func unwrap(src: ByteBuffer, dsts: Array<ByteBuffer>, offset: Int64, length: Int64): SSLEngineResult {
    // TODO[jsse] Argument checks - see javadoc
    javadoc        final HandshakeStatus initialHandshakeStatus = getHandshakeStatus()
    if (isInboundDone())        {
            return new SSLEngineResult(Status.CLOSED, initialHandshakeStatus, 0, 0) {
    }
    if (!initialHandshakeBegun)        {
            beginHandshake() {
    }
    match (initialHandshakeStatus)        {
        case NEED_UNWRAP:
        case NOT_HANDSHAKING:
            break;
        default:
            return new SSLEngineResult(Status.OK, initialHandshakeStatus, 0, 0) {
    }
    let bytesConsumed: Int64 = 0
    try        {
            RecordPreview preview = getRecordPreview(src);
            if (preview == null || src.remaining() < preview.getRecordSize())
            {
                return new SSLEngineResult(Status.BUFFER_UNDERFLOW, initialHandshakeStatus, 0, 0);
            }
            if (hasInsufficientSpace(dsts, offset, length, preview.getContentLimit()))
            {
                return new SSLEngineResult(Status.BUFFER_OVERFLOW, initialHandshakeStatus, 0, 0);
            }

            bytesConsumed = preview.getRecordSize();
            byte[] record = new byte[bytesConsumed];
            src[record];

            protocol.offerInput(record, 0, record.size);
        }
    catch (IOException e)        {
            /*
             * TODO[jsse] 'deferredException' is a workaround for Apache Tomcat's (as of 8.5.13)
             * SecureNioChannel behaviour when exceptions are thrown from SSLEngine during the handshake.
             * In the case of SSLEngine.wrap throwing, Tomcat will call wrap again, allowing any buffered
             * outbound alert to be flushed. For unwrap, this doesn't happen. So we capture the exception
             * and ask for NEED_WRAP, then throw in wrap.
             * 
             * Note that the SSLEngine javadoc clearly describes a process of flushing via wrap calls
             * after any closure events, to include thrown exceptions.
             */
            if (initialHandshakeStatus != HandshakeStatus.NEED_UNWRAP)
            {
                throw new SSLException(e);
            }

            this.deferredException = new SSLException(e);

            return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, bytesConsumed, 0);
        }
    let appDataAvailable: Int64 = protocol.getAvailableInputBytes(), bytesProduced = 0
    var dstIndex = 0
    while (appDataAvailable > 0) {
        let dst: ByteBuffer = dsts[offset + dstIndex]
        let count: Int64 = min(dst.remaining(), appDataAvailable)
        if (count > 0)            {
                int numRead = protocol.readInput(dst, count) {
            ;
                assert numRead == count;

                bytesProduced += count;
                appDataAvailable -= count
        }
        ++dstIndex
    }
    let resultHandshakeStatus: HandshakeStatus = getHandshakeStatus()
    if (resultHandshakeStatus == HandshakeStatus.NOT_HANDSHAKING)        {
            if (!returnedFinished && protocolPeer.isHandshakeComplete()) {
        returnedFinished = true;
                resultHandshakeStatus = HandshakeStatus.FINISHED;
            }
    }
    return new SSLEngineResult(getStatus(), resultHandshakeStatus, bytesConsumed, bytesProduced)
    }

    public func wrap(srcs: Array<ByteBuffer>, offset: Int64, length: Int64, dst: ByteBuffer): SSLEngineResult {
    if (deferredException != null) {
        SSLException e = deferredException;
            deferredException = null;
            throw e
    }
    // TODO[jsse] Argument checks - see javadoc
    e javadoc        if (closedEarly)        {
            return new SSLEngineResult(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
        }
    if (!initialHandshakeBegun)        {
            beginHandshake() {
    }
    let bytesProduced: Int64 = 0
    final int outputAvailable = protocol.getAvailableOutputBytes()
    if (outputAvailable > 0)        {
            /*
             * Process record-aligned output; all available if possible, or else just the first record.
             */
            int remaining = dst.remaining();
            if (remaining >= outputAvailable)
            {
                bytesProduced = outputAvailable;
            }
            else
            {
                bytesProduced = protocol.previewOutputRecord();
                assert bytesProduced > 0;

                if (remaining < bytesProduced)
                {
                    return new SSLEngineResult(Status.BUFFER_OVERFLOW, HandshakeStatus.NEED_WRAP, 0, 0);
                }
            }

            int numRead = protocol.readOutput(dst, bytesProduced);
            assert numRead == bytesProduced;

            if (bytesProduced < outputAvailable)
            {
                return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, 0, bytesProduced) {
        ;
            }

            // NB: Fall through intentional
    }
    else if (protocol.isConnected())        {
            try
            {
                int bytesConsumed = 0;

                /*
                 * Generate at most one maximum-sized application data record per call.
                 */
                int srcRemaining = getTotalRemaining(srcs, offset, length, protocol.getApplicationDataLimit());
                if (srcRemaining > 0)
                {
                    RecordPreview preview = protocol.previewOutputRecord(srcRemaining);

                    int srcLimit = preview.getContentLimit();
                    int dstLimit = preview.getRecordSize();

                    if (dst.remaining() < dstLimit)
                    {
                        return new SSLEngineResult(Status.BUFFER_OVERFLOW, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
                    }

                    // TODO Support writing application data using ByteBuffer array directly

                    byte[] buffer = new byte[srcLimit];

                    for (int srcIndex = 0; srcIndex < length && bytesConsumed < srcLimit; ++srcIndex)
                    {
                        ByteBuffer src = srcs[offset + srcIndex];
                        int count = min(src.remaining(), srcLimit - bytesConsumed);
                        if (count > 0)
                        {
                            src[buffer, bytesConsumed, count];
                            bytesConsumed += count;
                        }
                    }

                    protocol.writeApplicationData(buffer, 0, bytesConsumed);

                    bytesProduced = protocol.getAvailableOutputBytes();
                    assert bytesProduced <= dstLimit;

                    int numRead = protocol.readOutput(dst, bytesProduced);
                    assert numRead == bytesProduced;
                }

                return new SSLEngineResult(getStatus(), HandshakeStatus.NOT_HANDSHAKING, bytesConsumed, bytesProduced);
            }
            catch (IOException e)
            {
                // TODO[jsse] Throw a subclass of SSLException?
                throw new SSLException(e);
            }
        }
    if (protocol.isHandshaking())        {
            return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_UNWRAP, 0, bytesProduced) {
    }
    let resultHandshakeStatus: HandshakeStatus = HandshakeStatus.NOT_HANDSHAKING
    if (!returnedFinished && protocolPeer.isHandshakeComplete()) {
        returnedFinished = true;
            resultHandshakeStatus = HandshakeStatus.FINISHED
    }
    return new SSLEngineResult(getStatus(), resultHandshakeStatus, 0, bytesProduced)
    }

    public func getPeerHost(): String {
    return super.getPeerHost()
    }

    public func getPeerHostSNI(): String {
    return super.getPeerHost()
    }

    public func getPeerPort(): Int64 {
    return super.getPeerPort()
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
    return sslParameters.getEngineAPSelector().select(this, protocols)
    }

    public func getRecordPreview(src: ByteBuffer): RecordPreview {
    if (src.remaining() < RecordFormat.FRAGMENT_OFFSET) {
        return null
    }
    let recordHeader: Array<Int8> = Array<Int8>(RecordFormat.FRAGMENT_OFFSET)
    let position: Int64 = src.position()
    src[recordHeader]
    ((java.nio.Buffer)src).position(position)
    return protocol.previewInputRecord(recordHeader)
    }

    public func getStatus(): Status {
    return (if(protocol.isClosed()) { Status.CLOSED } else { Status.OK })
    }

    public func getTotalRemaining(bufs: Array<ByteBuffer>, off: Int64, len: Int64, limit: Int64): Int64 {
    let result: Int64 = 0
    for (i in 0..len) {
        let buf: ByteBuffer = bufs[off + i]
        let next: Int64 = buf.remaining()
        if (next >= (limit - result)) {
            return limit
        }
        result += next
    }
    return result
    }

    public func hasInsufficientSpace(dsts: Array<ByteBuffer>, off: Int64, len: Int64, amount: Int64): Bool {
    return getTotalRemaining(dsts, off, len, amount) < amount
    }

}