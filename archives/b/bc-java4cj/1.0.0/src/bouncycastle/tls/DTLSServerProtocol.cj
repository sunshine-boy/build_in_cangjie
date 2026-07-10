// DTLSServerProtocol.cj — 自动翻译
// 源: org.bouncycastle.tls.DTLSServerProtocol
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::collection
use std::io

class DTLSServerProtocol {

    public func getVerifyRequests(): Bool {
    return verifyRequests
    }

    public func setVerifyRequests(verifyRequests: Bool) {
    this.verifyRequests = verifyRequests
    }

    public func accept(server: TlsServer, transport: DatagramTransport): DTLSTransport {
    return accept(server, transport, null)
    }

    public func abortServerHandshake(state: ServerHandshakeState, alertDescription: Int16) {
    state.recordLayer.fail(alertDescription)
    invalidateSession(state)
    }

    public func serverHandshake(state: ServerHandshakeState, request: DTLSRequest): DTLSTransport {
    let server: TlsServer = state.server
    let serverContext: TlsServerContextImpl = state.serverContext
    let recordLayer: DTLSRecordLayer = state.recordLayer
    let securityParameters: SecurityParameters = serverContext.getSecurityParametersHandshake()
    let handshake: DTLSReliableHandshake = new DTLSReliableHandshake(serverContext, recordLayer,            server.getHandshakeTimeoutMillis(), server.getHandshakeResendTimeMillis(), request,            TlsUtils.getMaxHandshakeMessageSize(server))
    DTLSReliableHandshake.Message clientMessage = null
    if (null == request)        {
            clientMessage = handshake.receiveMessage();

            if (clientMessage.getType() == HandshakeType.client_hello)
            {
                processClientHello(state, clientMessage.getBody());
            }
            else
            {
                throw new TlsFatalAlert(AlertDescription.unexpected_message) {
        ;
            }

            clientMessage = null
    }
    else        {
            processClientHello(state, request.getClientHello());

            request = null;
        }
    {
            byte[] serverHelloBody = generateServerHello(state);

            handshake.sendMessage(HandshakeType.server_hello, serverHelloBody);
        }
    handshake.getHandshakeHash().notifyPRFDetermined()
    if (securityParameters.isResumedSession())        {
            securityParameters.masterSecret = state.sessionMasterSecret;
            recordLayer.initPendingEpoch(TlsUtils.initCipher(serverContext));

            // NOTE: Calculated exclusive of the Finished message itself
            securityParameters.localVerifyData = TlsUtils.calculateVerifyData(serverContext,
                handshake.getHandshakeHash(), true);
            handshake.sendMessage(HandshakeType.finished, securityParameters.getLocalVerifyData());

            // NOTE: Calculated exclusive of the actual Finished message from the client
            securityParameters.peerVerifyData = TlsUtils.calculateVerifyData(serverContext,
                handshake.getHandshakeHash(), false);
            processFinished(handshake.receiveMessageBody(HandshakeType.finished),
                securityParameters.getPeerVerifyData());

            handshake.finish();

            if (securityParameters.isExtendedMasterSecret() &&
                ProtocolVersion.DTLSv12.isEqualOrLaterVersionOf(securityParameters.getNegotiatedVersion()))
            {
                securityParameters.tlsUnique = securityParameters.getLocalVerifyData();
            }

            securityParameters.localCertificate = state.sessionParameters.getLocalCertificate();
            securityParameters.peerCertificate = state.sessionParameters.getPeerCertificate();
            securityParameters.pskIdentity = state.sessionParameters.getPSKIdentity();
            securityParameters.srpIdentity = state.sessionParameters.getSRPIdentity();

            serverContext.handshakeComplete(server, state.tlsSession);

            recordLayer.initHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);

            return new DTLSTransport(recordLayer) {
    }
    let serverSupplementalData: Vector = server.getServerSupplementalData()
    if (serverSupplementalData != null)        {
            byte[] supplementalDataBody = generateSupplementalData(serverSupplementalData);
            handshake.sendMessage(HandshakeType.supplemental_data, supplementalDataBody) {
    }
    state.keyExchange = TlsUtils.initKeyExchangeServer(serverContext, server)
    var serverCredentials: TlsCredentials? = null
    if (!KeyExchangeAlgorithm.isAnonymous(securityParameters.getKeyExchangeAlgorithm()))        {
            serverCredentials = TlsUtils.establishServerCredentials(server) {
    }
    // Server certificate
    rtificate        {
            Certificate serverCertificate = null;

            ByteArrayOutputStream endPointHash = new ByteArrayOutputStream();
            if (serverCredentials == null)
            {
                state.keyExchange.skipServerCredentials();
            }
            else
            {
                state.keyExchange.processServerCredentials(serverCredentials);

                serverCertificate = serverCredentials.getCertificate();

                sendCertificateMessage(serverContext, handshake, serverCertificate, endPointHash);
            }
            securityParameters.tlsServerEndPoint = endPointHash.toByteArray();

            // TODO[RFC 3546] Check whether empty certificates is possible, allowed, or excludes CertificateStatus
            if (serverCertificate == null || serverCertificate.size == 0)
            {
                securityParameters.statusRequestVersion = 0;
            }
        }
    if (securityParameters.getStatusRequestVersion() > 0)        {
            CertificateStatus certificateStatus = server.getCertificateStatus();
            if (certificateStatus != null)
            {
                byte[] certificateStatusBody = generateCertificateStatus(state, certificateStatus);
                handshake.sendMessage(HandshakeType.certificate_status, certificateStatusBody) {
        ;
            }
    }
    let serverKeyExchange: Array<Int8> = state.keyExchange.generateServerKeyExchange()
    if (serverKeyExchange != null)        {
            handshake.sendMessage(HandshakeType.server_key_exchange, serverKeyExchange) {
    }
    if (serverCredentials != null)        {
            state.certificateRequest = server.getCertificateRequest();

            if (null == state.certificateRequest)
            {
                /*
                 * For static agreement key exchanges, CertificateRequest is required since
                 * the client Certificate message is mandatory but can only be sent if the
                 * server requests it.
                 */
                if (!state.keyExchange.requiresCertificateVerify())
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }
            }
            else
            {
                if (TlsUtils.isTLSv12(serverContext) != (state.certificateRequest.getSupportedSignatureAlgorithms() != null))
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }

                state.certificateRequest = TlsUtils.validateCertificateRequest(state.certificateRequest, state.keyExchange);

                TlsUtils.establishServerSigAlgs(securityParameters, state.certificateRequest);

                if (ProtocolVersion.DTLSv12 == securityParameters.getNegotiatedVersion())
                {
                    TlsUtils.trackHashAlgorithms(handshake.getHandshakeHash(), securityParameters.getServerSigAlgs());

                    if (serverContext.getCrypto().hasAnyStreamVerifiers(securityParameters.getServerSigAlgs()))
                    {
                        handshake.getHandshakeHash().forceBuffering();
                    }
                }
                else
                {
                    if (serverContext.getCrypto().hasAnyStreamVerifiersLegacy(state.certificateRequest.getCertificateTypes()))
                    {
                        handshake.getHandshakeHash().forceBuffering() {
        ;
                    }
                }
            }
    }
    handshake.getHandshakeHash().sealHashAlgorithms()
    if (null != state.certificateRequest)        {
            byte[] certificateRequestBody = generateCertificateRequest(state, state.certificateRequest);
            handshake.sendMessage(HandshakeType.certificate_request, certificateRequestBody) {
    }
    handshake.sendMessage(HandshakeType.server_hello_done, TlsUtils.EMPTY_BYTES)
    clientMessage = handshake.receiveMessage()
    if (clientMessage.getType() == HandshakeType.supplemental_data)        {
            processClientSupplementalData(state, clientMessage.getBody());
            clientMessage = handshake.receiveMessage() {
    }
    else        {
            server.processClientSupplementalData(null);
        }
    if (state.certificateRequest == null)        {
            state.keyExchange.skipClientCredentials() {
    }
    else        {
            if (clientMessage.getType() == HandshakeType.certificate)
            {
                processClientCertificate(state, clientMessage.getBody());
                clientMessage = handshake.receiveMessage();
            }
            else
            {
                if (TlsUtils.isTLSv12(serverContext))
                {
                    /*
                     * RFC 5246 If no suitable certificate is available, the client MUST send a
                     * certificate message containing no certificates.
                     * 
                     * NOTE: In previous RFCs, this was SHOULD instead of MUST.
                     */
                    throw new TlsFatalAlert(AlertDescription.unexpected_message);
                }

                notifyClientCertificate(state, Certificate.EMPTY_CHAIN);
            }
        }
    if (clientMessage.getType() == HandshakeType.client_key_exchange)        {
            processClientKeyExchange(state, clientMessage.getBody()) {
    }
    else        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message);
        }
    securityParameters.sessionHash = TlsUtils.getCurrentPRFHash(handshake.getHandshakeHash())
    TlsProtocol.establishMasterSecret(serverContext, state.keyExchange)
    state.keyExchange = null
    recordLayer.initPendingEpoch(TlsUtils.initCipher(serverContext))
    // * RFC 5246 7.4.8 This message is only sent following a client certificate that has signing
         * capability (i.e., all certificates except those containing fixed Diffie-Hellman
         * parameters).
    // {
            if (expectCertificateVerifyMessage(state))
            {
                clientMessage = handshake.receiveMessageDelayedDigest(HandshakeType.certificate_verify);
                byte[] certificateVerifyBody = clientMessage.getBody();
                processCertificateVerify(state, certificateVerifyBody, handshake.getHandshakeHash());
                handshake.prepareToFinish();
                handshake.updateHandshakeMessagesDigest(clientMessage);
            }
            else
            {
                handshake.prepareToFinish();
            }
        }
    clientMessage = null
    // NOTE: Calculated exclusive of the actual Finished message from the client
    he client        securityParameters.peerVerifyData = TlsUtils.calculateVerifyData(serverContext, handshake.getHandshakeHash(),            false)
    processFinished(handshake.receiveMessageBody(HandshakeType.finished), securityParameters.getPeerVerifyData())
    if (state.expectSessionTicket)        {
            /*
             * TODO[new_session_ticket] Check the server-side rules regarding the session ID, since the client
             * is going to ignore any session ID it received once it sees the new_session_ticket message.
             */

            NewSessionTicket newSessionTicket = server.getNewSessionTicket();
            byte[] newSessionTicketBody = generateNewSessionTicket(state, newSessionTicket);
            handshake.sendMessage(HandshakeType.new_session_ticket, newSessionTicketBody) {
    }
    // NOTE: Calculated exclusive of the Finished message itself
    ge itself        securityParameters.localVerifyData = TlsUtils.calculateVerifyData(serverContext, handshake.getHandshakeHash(),            true)
    handshake.sendMessage(HandshakeType.finished, securityParameters.getLocalVerifyData())
    handshake.finish()
    state.sessionMasterSecret = securityParameters.getMasterSecret()
    // TODO Consider filtering extensions that aren't relevant to resumed sessions
    state.sessionParameters = new SessionParameters.Builder()            .setCipherSuite(securityParameters.getCipherSuite())            .setExtendedMasterSecret(securityParameters.isExtendedMasterSecret())            .setLocalCertificate(securityParameters.getLocalCertificate())            .setMasterSecret(serverContext.getCrypto().adoptSecret(state.sessionMasterSecret))            .setNegotiatedVersion(securityParameters.getNegotiatedVersion())            .setPeerCertificate(securityParameters.getPeerCertificate())            .setPSKIdentity(securityParameters.getPSKIdentity())            .setSRPIdentity(securityParameters.getSRPIdentity())med sessions            .setServerExtensions(state.serverExtensions)            .build()
    state.tlsSession = TlsUtils.importSession(securityParameters.getSessionID(), state.sessionParameters)
    if (ProtocolVersion.DTLSv12.isEqualOrLaterVersionOf(securityParameters.getNegotiatedVersion()))        {
            securityParameters.tlsUnique = securityParameters.getPeerVerifyData() {
    }
    serverContext.handshakeComplete(server, state.tlsSession)
    recordLayer.initHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy)
    return DTLSTransport(recordLayer)
    }

    public func generateCertificateRequest(state: ServerHandshakeState, certificateRequest: CertificateRequest): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    certificateRequest.encode(state.serverContext, buf)
    return buf.toByteArray()
    }

    public func generateCertificateStatus(state: ServerHandshakeState, certificateStatus: CertificateStatus): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // TODO[tls13] Ensure this cannot happen for (D)TLS1.3+
    )TLS1.3+        certificateStatus.encode(buf);        return buf.toByteArray()
    }

    public func generateNewSessionTicket(state: ServerHandshakeState, newSessionTicket: NewSessionTicket): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    newSessionTicket.encode(buf)
    return buf.toByteArray()
    }

    public func generateServerHello(state: ServerHandshakeState): Array<Int8> {
    let server: TlsServer = state.server
    let serverContext: TlsServerContextImpl = state.serverContext
    let securityParameters: SecurityParameters = serverContext.getSecurityParametersHandshake()
    var serverVersion: ProtocolVersion
    // NOT renegotiating
    gotiating        {
            serverVersion = server.getServerVersion();
            if (!ProtocolVersion.contains(serverContext.getClientSupportedVersions(), serverVersion))
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            // TODO[dtls13] Read draft/RFC for guidance on the legacy_record_version field
//            ProtocolVersion legacy_record_version = server_version.isLaterVersionOf(ProtocolVersion.DTLSv12)
//                ? ProtocolVersion.DTLSv12
//                : server_version;
//
//            state.recordLayer.setWriteVersion(legacy_record_version);
            securityParameters.negotiatedVersion = serverVersion;
        }
    // TODO[dtls13]
    //        if (ProtocolVersion.DTLSv13.isEqualOrEarlierVersionOf(serverVersion))
    //        {
    //            // See RFC 8446 D.4.
    //            state.recordLayer.setIgnoreChangeCipherSpec(true);
    //
    //            state.recordLayer.setReadVersion(ProtocolVersion.DTLSv12);
    //            state.recordLayer.setWriteVersion(ProtocolVersion.DTLSv12);
    //
    //            return generate13ServerHello(clientHello, clientHelloMessage, false);
    //        }
    O[dtls13]        state.recordLayer.setReadVersion(serverVersion)
    state.recordLayer.setWriteVersion(serverVersion)
    {
            boolean useGMTUnixTime = server.shouldUseGMTUnixTime();

            securityParameters.serverRandom = TlsProtocol.createRandomBlock(useGMTUnixTime, serverContext);

            if (!serverVersion == ProtocolVersion.getLatestDTLS(server.getProtocolVersions()))
            {
                TlsUtils.writeDowngradeMarker(serverVersion, securityParameters.getServerRandom());
            }
        }
    let clientHelloExtensions: Hashtable = state.clientHello.getExtensions()
    let sessionToResume: TlsSession = server.getSessionToResume(state.clientHello.getSessionID())
    let resumedSession: Bool = establishSession(state, sessionToResume)
    if (resumedSession && !serverVersion == state.sessionParameters.getNegotiatedVersion()) {
        resumedSession = false
    }
    // TODO Check the session cipher suite is selectable by the same rules that getSelectedCipherSuite uses
    // TODO Check the resumed session has a peer certificate if we NEED client-auth
    // extended_master_secret
    uite usesient-auther_secret        {
            boolean negotiateEMS = false;

            if (TlsUtils.isExtendedMasterSecretOptional(serverVersion) &&
                server.shouldUseExtendedMasterSecret())
            {
                if (TlsExtensionsUtils.hasExtendedMasterSecretExtension(clientHelloExtensions))
                {
                    negotiateEMS = true;
                }
                else if (server.requiresExtendedMasterSecret())
                {
                    throw new TlsFatalAlert(AlertDescription.handshake_failure,
                        "Extended Master Secret extension is required");
                }
                else if (resumedSession)
                {
                    if (state.sessionParameters.isExtendedMasterSecret())
                    {
                        throw new TlsFatalAlert(AlertDescription.handshake_failure,
                            "Extended Master Secret extension is required for EMS session resumption");
                    }

                    if (!server.allowLegacyResumption())
                    {
                        throw new TlsFatalAlert(AlertDescription.handshake_failure,
                            "Extended Master Secret extension is required for legacy session resumption");
                    }
                }
            }

            if (resumedSession && negotiateEMS != state.sessionParameters.isExtendedMasterSecret())
            {
                resumedSession = false;
            }

            securityParameters.extendedMasterSecret = negotiateEMS;
        }
    if (!resumedSession)        {
            cancelSession(state);

            byte[] newSessionID = server.getNewSessionID();
            if (null == newSessionID)
            {
                newSessionID = TlsUtils.EMPTY_BYTES;
            }

            state.tlsSession = TlsUtils.importSession(newSessionID, null) {
    }
    securityParameters.resumedSession = resumedSession
    securityParameters.sessionID = state.tlsSession.getSessionID()
    server.notifySession(state.tlsSession)
    TlsUtils.negotiatedVersionDTLSServer(serverContext)
    {
            int cipherSuite = validateSelectedCipherSuite(server.getSelectedCipherSuite(),
                AlertDescription.internal_error);

            if (!TlsUtils.isValidCipherSuiteSelection(state.clientHello.getCipherSuites(), cipherSuite) ||
                !TlsUtils.isValidVersionForCipherSuite(cipherSuite, securityParameters.getNegotiatedVersion()))
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            TlsUtils.negotiatedCipherSuite(securityParameters, cipherSuite);
        }
    {
            Hashtable sessionServerExtensions = resumedSession
                ?   state.sessionParameters.readServerExtensions()
                :   server.getServerExtensions();

            state.serverExtensions = TlsExtensionsUtils.ensureExtensionsInitialised(sessionServerExtensions);
        }
    server.getServerExtensionsForConnection(state.serverExtensions)
    // NOT renegotiating
    gotiating        {
            /*
             * RFC 5746 3.6. Server Behavior: Initial Handshake (both full and session-resumption)
             */
            if (securityParameters.isSecureRenegotiation())
            {
                byte[] serverRenegExtData = TlsUtils.getExtensionData(state.serverExtensions,
                    TlsProtocol.EXT_RenegotiationInfo);
                boolean noRenegExt = (null == serverRenegExtData);

                if (noRenegExt)
                {
                    /*
                     * Note that sending a "renegotiation_info" extension in response to a ClientHello
                     * containing only the SCSV is an explicit exception to the prohibition in RFC 5246,
                     * Section 7.4.1.4, on the server sending unsolicited extensions and is only allowed
                     * because the client is signaling its willingness to receive the extension via the
                     * TLS_EMPTY_RENEGOTIATION_INFO_SCSV SCSV.
                     */

                    /*
                     * If the secure_renegotiation flag is set to TRUE, the server MUST include an empty
                     * "renegotiation_info" extension in the ServerHello message.
                     */
                    state.serverExtensions.put(TlsProtocol.EXT_RenegotiationInfo, TlsProtocol.createRenegotiationInfo(TlsUtils.EMPTY_BYTES));
                }
            }
        }
    if (securityParameters.isExtendedMasterSecret())        {
            TlsExtensionsUtils.addExtendedMasterSecretExtension(state.serverExtensions) {
    }
    else        {
            state.serverExtensions.remove(TlsExtensionsUtils.EXT_extended_master_secret);
        }
    // Heartbeats
    eartbeats        if (null != state.heartbeat || HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy)        {
            TlsExtensionsUtils.addHeartbeatExtension(state.serverExtensions, new HeartbeatExtension(state.heartbeatPolicy));
        }
    securityParameters.applicationProtocol = TlsExtensionsUtils.getALPNExtensionServer(state.serverExtensions)
    securityParameters.applicationProtocolSet = true
    // Connection ID
    ection ID        if (ProtocolVersion.DTLSv12 == securityParameters.getNegotiatedVersion())        {
            /*
             * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
             * negotiated afresh.
             */
            byte[] serverConnectionID = TlsExtensionsUtils.getConnectionIDExtension(state.serverExtensions);
            if (serverConnectionID != null)
            {
                byte[] clientConnectionID = TlsExtensionsUtils.getConnectionIDExtension(clientHelloExtensions);
                if (clientConnectionID == null)
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }

                securityParameters.connectionIDLocal = clientConnectionID;
                securityParameters.connectionIDPeer = serverConnectionID;
            }
        }
    if (!state.serverExtensions.size == 0)        {
            securityParameters.encryptThenMAC = TlsExtensionsUtils.hasEncryptThenMACExtension(state.serverExtensions);

            securityParameters.maxFragmentLength = TlsUtils.processMaxFragmentLengthExtension(
                resumedSession ? null : clientHelloExtensions, state.serverExtensions,
                AlertDescription.internal_error);

            securityParameters.truncatedHMac = TlsExtensionsUtils.hasTruncatedHMacExtension(state.serverExtensions);

            if (!resumedSession)
            {
                if (TlsUtils.hasExpectedEmptyExtensionData(state.serverExtensions,
                    TlsExtensionsUtils.EXT_status_request_v2, AlertDescription.internal_error))
                {
                    securityParameters.statusRequestVersion = 2;
                }
                else if (TlsUtils.hasExpectedEmptyExtensionData(state.serverExtensions,
                    TlsExtensionsUtils.EXT_status_request, AlertDescription.internal_error))
                {
                    securityParameters.statusRequestVersion = 1;
                }

                TlsCrypto crypto = serverContext.getCrypto();
                securityParameters.clientCertificateType = TlsUtils.processClientCertificateTypeExtension(
                    crypto, clientHelloExtensions, state.serverExtensions, AlertDescription.internal_error);
                securityParameters.serverCertificateType = TlsUtils.processServerCertificateTypeExtension(
                    crypto, clientHelloExtensions, state.serverExtensions, AlertDescription.internal_error);

                state.expectSessionTicket = TlsUtils.hasExpectedEmptyExtensionData(state.serverExtensions,
                    TlsProtocol.EXT_SessionTicket, AlertDescription.internal_error) {
        ;
            }
    }
    let serverHello: ServerHello = new ServerHello(serverVersion, securityParameters.getServerRandom(),            securityParameters.getSessionID(), securityParameters.getCipherSuite(), state.serverExtensions)
    state.clientHello = null
    applyMaxFragmentLengthExtension(state.recordLayer, securityParameters.getMaxFragmentLength())
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    serverHello.encode(serverContext, buf)
    return buf.toByteArray()
    }

    public func cancelSession(state: ServerHandshakeState) {
    if (state.sessionMasterSecret != null)        {
            state.sessionMasterSecret.destroy() {
        ;
            state.sessionMasterSecret = null
    }
    if (state.sessionParameters != null)        {
            state.sessionParameters.clear() {
        ;
            state.sessionParameters = null
    }
    state.tlsSession = null
    }

    public func establishSession(state: ServerHandshakeState, sessionToResume: TlsSession): Bool {
    state.tlsSession = null
    state.sessionParameters = null
    state.sessionMasterSecret = null
    if (null == sessionToResume || !sessionToResume.isResumable()) {
        return false
    }
    let sessionParameters: SessionParameters = sessionToResume.exportSessionParameters()
    if (null == sessionParameters) {
        return false
    }
    let sessionVersion: ProtocolVersion = sessionParameters.getNegotiatedVersion()
    if (null == sessionVersion || !sessionVersion.isDTLS()) {
        return false
    }
    if (!sessionParameters.isExtendedMasterSecret() &&            !TlsUtils.isExtendedMasterSecretOptional(sessionVersion)) {
        return false
    }
    let crypto: TlsCrypto = state.serverContext.getCrypto()
    let sessionMasterSecret: TlsSecret = TlsUtils.getSessionMasterSecret(crypto, sessionParameters.getMasterSecret())
    if (null == sessionMasterSecret) {
        return false
    }
    state.tlsSession = sessionToResume
    state.sessionParameters = sessionParameters
    state.sessionMasterSecret = sessionMasterSecret
    return true
    }

    public func invalidateSession(state: ServerHandshakeState) {
    if (state.tlsSession != null)        {
            state.tlsSession.invalidate() {
    }
    cancelSession(state)
    }

    public func notifyClientCertificate(state: ServerHandshakeState, clientCertificate: Certificate) {
    if (null == state.certificateRequest)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    TlsUtils.processClientCertificate(state.serverContext, clientCertificate, state.keyExchange, state.server)
    }

    public func processClientCertificate(state: ServerHandshakeState, body: Array<Int8>) {
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    Certificate.ParseOptions options = new Certificate.ParseOptions()            .setCertificateType(state.serverContext.getSecurityParametersHandshake().getClientCertificateType())            .setMaxChainLength(state.server.getMaxCertificateChainLength())
    let clientCertificate: Certificate = Certificate.parse(options, state.serverContext, buf, null)
    TlsProtocol.assertEmpty(buf)
    notifyClientCertificate(state, clientCertificate)
    }

    public func processCertificateVerify(state: ServerHandshakeState, body: Array<Int8>, handshakeHash: TlsHandshakeHash) {
    if (state.certificateRequest == null)        {
            throw new IllegalStateException() {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    let serverContext: TlsServerContextImpl = state.serverContext
    let certificateVerify: DigitallySigned = DigitallySigned.parse(serverContext, buf)
    TlsProtocol.assertEmpty(buf)
    TlsUtils.verifyCertificateVerifyClient(serverContext, state.certificateRequest, certificateVerify,            handshakeHash)
    }

    public func processClientHello(state: ServerHandshakeState, body: Array<Int8>) {
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    let clientHello: ClientHello = ClientHello.parse(buf, NullOutputStream.INSTANCE)
    processClientHello(state, clientHello)
    }

    public func processClientKeyExchange(state: ServerHandshakeState, body: Array<Int8>) {
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    state.keyExchange.processClientKeyExchange(buf)
    TlsProtocol.assertEmpty(buf)
    }

    public func processClientSupplementalData(state: ServerHandshakeState, body: Array<Int8>) {
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    let clientSupplementalData: Vector = TlsProtocol.readSupplementalDataMessage(buf)
    state.server.processClientSupplementalData(clientSupplementalData)
    }

    public func expectCertificateVerifyMessage(state: ServerHandshakeState): Bool {
    if (null == state.certificateRequest) {
        return false
    }
    let clientCertificate: Certificate = state.serverContext.getSecurityParametersHandshake().getPeerCertificate()
    return null != clientCertificate && !clientCertificate.size == 0            && (null == state.keyExchange || state.keyExchange.requiresCertificateVerify())
    }

}