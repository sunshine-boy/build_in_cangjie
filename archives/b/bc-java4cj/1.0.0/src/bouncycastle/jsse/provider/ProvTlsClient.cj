// ProvTlsClient.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvTlsClient
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::x500::X500Name
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCX509Key
use bouncycastle::jsse::provider::SignatureSchemeInfo::PerConnection
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::AlertLevel
use bouncycastle::tls::CertificateRequest
use bouncycastle::tls::CertificateStatusRequest
use bouncycastle::tls::CertificateStatusRequestItemV2
use bouncycastle::tls::CertificateStatusType
use bouncycastle::tls::DefaultTlsClient
use bouncycastle::tls::IdentifierType
use bouncycastle::tls::OCSPStatusRequest
use bouncycastle::tls::ProtocolName
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::ServerName
use bouncycastle::tls::SessionParameters
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsAuthentication
use bouncycastle::tls::TlsContext
use bouncycastle::tls::TlsCredentials
use bouncycastle::tls::TlsDHGroupVerifier
use bouncycastle::tls::TlsExtensionsUtils
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsServerCertificate
use bouncycastle::tls::TlsSession
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::TrustedAuthority
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::util::Arrays
use bouncycastle::util::IPAddress
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

class ProvTlsClient {

    public func getID(): String {
    return clientID
    }

    public func getSession(): ProvSSLSession {
    return sslSession
    }

    public func getTlsContext(): TlsContext {
    return context
    }

    public func getCertificateAuthorities(): Vector<X500Name> {
    if (provClientEnableCA)        {
            /*
             * TODO[tls13] Avoid fetching the CAs more than once if this method and
             * getTrustedCAIndication are both called.
             */
            return JsseUtils.getCertificateAuthorities(manager.getContextData().getX509TrustManager()) {
    }
    return null
    }

    public func getCertificateStatusRequest(): CertificateStatusRequest {
    if (!provClientEnableStatusRequest) {
        return null
    }
    // JSSE API provides no way to specify responders or extensions, so use default request
    t request        OCSPStatusRequest ocspStatusRequest = new OCSPStatusRequest(null, null)
    return CertificateStatusRequest(CertificateStatusType.ocsp, ocspStatusRequest)
    }

    public func getMultiCertStatusRequest(): Vector<CertificateStatusRequestItemV2> {
    if (!provClientEnableStatusRequest) {
        return null
    }
    // JSSE API provides no way to specify responders or extensions, so use default request
    t request        OCSPStatusRequest ocspStatusRequest = new OCSPStatusRequest(null, null)
    let result: Vector<CertificateStatusRequestItemV2> = new Vector<CertificateStatusRequestItemV2>(2)
    result.append(new CertificateStatusRequestItemV2(CertificateStatusType.ocsp_multi, ocspStatusRequest))
    result.append(new CertificateStatusRequestItemV2(CertificateStatusType.ocsp, ocspStatusRequest))
    return result
    }

    public func getProtocolNames(): Vector<ProtocolName> {
    return JsseUtils.getProtocolNames(sslParameters.getApplicationProtocols())
    }

    public func getSupportedGroups(namedGroupRolesRaw: Vector): Vector<Int64> {
    // NOTE: Ignore roles; BCJSSE determines supported groups BEFORE signature schemes and cipher suites
    //        @SuppressWarnings("unchecked")
    //        Vector<Integer> namedGroupRoles = namedGroupRolesRaw;
    suites          return NamedGroupInfo.getSupportedGroupsLocalClient(jsseSecurityParameters.namedGroups)
    }

    public func getSNIServerNames(): Vector<ServerName> {
    if (provEnableSNIExtension)        {
            List<BCSNIServerName> sniServerNames = sslParameters.getServerNames();
            if (null == sniServerNames)
            {
                /*
                 * A fully qualified domain name (FQDN) may contain a trailing dot. We remove it for the
                 * purpose of SNI and endpoint ID checks (e.g. SNIHostName doesn't permit it).
                 */
                String peerHostSNI = JsseUtils.stripTrailingDot(manager.getPeerHostSNI());

                /*
                 * TODO[jsse] Consider removing the restriction that the name must contain a '.'
                 * character, which is currently there for compatibility with SunJSSE.
                 */
                if (null != peerHostSNI && peerHostSNI.indexOf('.') > 0 && !IPAddress.isValid(peerHostSNI))
                {
                    try
                    {
                        sniServerNames = Collections.<BCSNIServerName>singletonList(new BCSNIHostName(peerHostSNI));
                    }
                    catch (RuntimeException e)
                    {
                        LOG.fine(clientID + ": Failed to add peer host as default SNI host_name: " + peerHostSNI);
                    }
                }
            }

            // NOTE: We follow SunJSSE behaviour and disable SNI if there are no server names to send
            if (null != sniServerNames && !sniServerNames.size == 0)
            {
                Vector<ServerName> serverNames = new Vector<ServerName>(sniServerNames.size);
                for (BCSNIServerName sniServerName : sniServerNames)
                {
                    serverNames.append(new ServerName((short)sniServerName.getType(), sniServerName.getEncoded())) {
        ;
                }
                return serverNames;
            }
        }
        return null
    }
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return null
    }

    public func getSupportedSignatureAlgorithms(): Vector<SignatureAndHashAlgorithm> {
    return jsseSecurityParameters.signatureSchemes.getLocalSignatureAndHashAlgorithms()
    }

    public func getSupportedSignatureAlgorithmsCert(): Vector<SignatureAndHashAlgorithm> {
    let result: Vector<SignatureAndHashAlgorithm> = jsseSecurityParameters.signatureSchemes            .getLocalSignatureAndHashAlgorithmsCert()
    if (result == null && !provClientOmitSigAlgsCert)        {
            result = jsseSecurityParameters.signatureSchemes.getLocalSignatureAndHashAlgorithms() {
    }
    return result
    }

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return null
    }

    public func getTrustedCAIndication(): Vector<TrustedAuthority> {
    if (provClientEnableTrustedCAKeys)        {
            Vector<X500Name> certificateAuthorities = JsseUtils
                .getCertificateAuthorities(manager.getContextData().getX509TrustManager());

            if (null != certificateAuthorities)
            {
                Vector<TrustedAuthority> trustedCAKeys = new Vector<TrustedAuthority>(certificateAuthorities.size);
                for (X500Name certificateAuthority : certificateAuthorities)
                {
                    trustedCAKeys.append(new TrustedAuthority(IdentifierType.x509_name, certificateAuthority)) {
        ;
                }
                return trustedCAKeys;
            }
    }
    return null
    }

    public func allowLegacyResumption(): Bool {
    return JsseUtils.allowLegacyResumption()
    }

    public func isHandshakeComplete(): Bool {
    return handshakeComplete
    }

    public func getDHGroupVerifier(): TlsDHGroupVerifier {
    return ProvDHGroupVerifier()
    }

    public func getAuthentication(): TlsAuthentication {
    return new TlsAuthentication()        {
            public TlsCredentials getClientCredentials(CertificateRequest certificateRequest) throws IOException
            {
                final ContextData contextData = manager.getContextData();
                final SecurityParameters securityParameters = context.getSecurityParametersHandshake();
                final ProtocolVersion negotiatedVersion = securityParameters.getNegotiatedVersion();
                final boolean isTLSv13 = TlsUtils.isTLSv13(negotiatedVersion);

                // Setup the peer supported signature schemes  
                {
                    @SuppressWarnings("unchecked")
                    Vector<SignatureAndHashAlgorithm> serverSigAlgs = (Vector<SignatureAndHashAlgorithm>)
                        securityParameters.getServerSigAlgs();
                    @SuppressWarnings("unchecked")
                    Vector<SignatureAndHashAlgorithm> serverSigAlgsCert = (Vector<SignatureAndHashAlgorithm>)
                        securityParameters.getServerSigAlgsCert();

                    /*
                     * TODO[tls13] Legacy schemes (cert-only for TLS 1.3) complicate these conversions. Consider which
                     * (if any) of these should be constrained by locally enabled schemes (especially once
                     * jdk.tls.signatureSchemes support added).
                     */
                    List<SignatureSchemeInfo> peerSigSchemes = contextData.getSignatureSchemes(serverSigAlgs);
                    List<SignatureSchemeInfo> peerSigSchemesCert = null;
                    if (serverSigAlgsCert != serverSigAlgs)
                    {
                        peerSigSchemesCert = contextData.getSignatureSchemes(serverSigAlgsCert);
                    }

                    jsseSecurityParameters.signatureSchemes.notifyPeerData(peerSigSchemes, peerSigSchemesCert);

                    if (LOG.isLoggable(Level.FINEST))
                    {
                        {
                            String title = clientID + " peer signature_algorithms";
                            LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemes));
                        }

                        if (peerSigSchemesCert != null)
                        {
                            String title = clientID + " peer signature_algorithms_cert";
                            LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemesCert));
                        }
                    }
                }

                if (DummyX509KeyManager.INSTANCE == contextData.getX509KeyManager())
                {
                    return null;
                }

                @SuppressWarnings("unchecked")
                Principal[] issuers = JsseUtils.toX500Principals(certificateRequest.getCertificateAuthorities());

                byte[] certificateRequestContext = certificateRequest.getCertificateRequestContext();
                if (isTLSv13 != (null != certificateRequestContext))
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }

                short[] certificateTypes = certificateRequest.getCertificateTypes();
                if (isTLSv13 != (null == certificateTypes))
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }

                if (isTLSv13)
                {
                    return selectClientCredentials13(issuers, certificateRequestContext);
                }
                else if (TlsUtils.isSignatureAlgorithmsExtensionAllowed(negotiatedVersion))
                {
                    return selectClientCredentials12(issuers, certificateTypes);
                }
                else
                {
                    return selectClientCredentialsLegacy(issuers, certificateTypes);
                }
            }

            public void notifyServerCertificate(TlsServerCertificate serverCertificate) throws IOException
            {
                if (null == serverCertificate || null == serverCertificate.getCertificate()
                    || serverCertificate.getCertificate().isEmpty())
                {
                    throw new TlsFatalAlert(AlertDescription.handshake_failure);
                }

                X509Certificate[] chain = JsseUtils.getX509CertificateChain(getCrypto(),
                    serverCertificate.getCertificate());

                String authType = JsseUtils.getAuthTypeServer(
                    context.getSecurityParametersHandshake().getKeyExchangeAlgorithm());

                jsseSecurityParameters.statusResponses = JsseUtils.getStatusResponses(
                    serverCertificate.getCertificateStatus());

                manager.checkServerTrusted(chain, authType);
            }
        }
    }

    public func getClientCredentials(certificateRequest: CertificateRequest): TlsCredentials {
    final ContextData contextData = manager.getContextData()
    final SecurityParameters securityParameters = context.getSecurityParametersHandshake()
    final ProtocolVersion negotiatedVersion = securityParameters.getNegotiatedVersion()
    final boolean isTLSv13 = TlsUtils.isTLSv13(negotiatedVersion)
    // Setup the peer supported signature schemes
    gnature schemes                  {
                    @SuppressWarnings("unchecked")
                    Vector<SignatureAndHashAlgorithm> serverSigAlgs = (Vector<SignatureAndHashAlgorithm>)
                        securityParameters.getServerSigAlgs();
                    @SuppressWarnings("unchecked")
                    Vector<SignatureAndHashAlgorithm> serverSigAlgsCert = (Vector<SignatureAndHashAlgorithm>)
                        securityParameters.getServerSigAlgsCert();

                    /*
                     * TODO[tls13] Legacy schemes (cert-only for TLS 1.3) complicate these conversions. Consider which
                     * (if any) of these should be constrained by locally enabled schemes (especially once
                     * jdk.tls.signatureSchemes support added).
                     */
                    List<SignatureSchemeInfo> peerSigSchemes = contextData.getSignatureSchemes(serverSigAlgs);
                    List<SignatureSchemeInfo> peerSigSchemesCert = null;
                    if (serverSigAlgsCert != serverSigAlgs)
                    {
                        peerSigSchemesCert = contextData.getSignatureSchemes(serverSigAlgsCert);
                    }

                    jsseSecurityParameters.signatureSchemes.notifyPeerData(peerSigSchemes, peerSigSchemesCert);

                    if (LOG.isLoggable(Level.FINEST))
                    {
                        {
                            String title = clientID + " peer signature_algorithms";
                            LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemes));
                        }

                        if (peerSigSchemesCert != null)
                        {
                            String title = clientID + " peer signature_algorithms_cert";
                            LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemesCert));
                        }
                    }
                }
    if (DummyX509KeyManager.INSTANCE == contextData.getX509KeyManager()) {
        return null
    }
    @SuppressWarnings("unchecked")                Principal[] issuers = JsseUtils.toX500Principals(certificateRequest.getCertificateAuthorities())
    let certificateRequestContext: Array<Int8> = certificateRequest.getCertificateRequestContext()
    if (isTLSv13 != (null != certificateRequestContext))                {
                    throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let certificateTypes: Array<Int16> = certificateRequest.getCertificateTypes()
    if (isTLSv13 != (null == certificateTypes))                {
                    throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    if (isTLSv13)                {
                    return selectClientCredentials13(issuers, certificateRequestContext) {
    }
    else if (TlsUtils.isSignatureAlgorithmsExtensionAllowed(negotiatedVersion))                {
                    return selectClientCredentials12(issuers, certificateTypes);
                }
    else                {
                    return selectClientCredentialsLegacy(issuers, certificateTypes);
                }
    }

    public func notifyServerCertificate(serverCertificate: TlsServerCertificate) {
    if (null == serverCertificate || null == serverCertificate.getCertificate()                    || serverCertificate.getCertificate().isEmpty())                {
                    throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    let chain: Array<X509Certificate> = JsseUtils.getX509CertificateChain(getCrypto(),                    serverCertificate.getCertificate())
    let authType: String = JsseUtils.getAuthTypeServer(                    context.getSecurityParametersHandshake().getKeyExchangeAlgorithm())
    jsseSecurityParameters.statusResponses = JsseUtils.getStatusResponses(                    serverCertificate.getCertificateStatus())
    manager.checkServerTrusted(chain, authType)
    }

    public func getCrypto(): JcaTlsCrypto {
    return manager.getContextData().getCrypto()
    }

    public func getEarlyKeyShareGroups(): Vector {
    let jsse: Vector = jsseSecurityParameters.namedGroups.getLocalEarly()
    if (jsse != null) {
        return jsse
    }
    return super.getEarlyKeyShareGroups()
    }

    public func getMaxCertificateChainLength(): Int64 {
    return JsseUtils.getMaxInboundCertChainLenClient()
    }

    public func getHandshakeTimeoutMillis(): Int64 {
    return manager.getContextData().getHandshakeTimeoutMillis()
    }

    public func getMaxHandshakeMessageSize(): Int64 {
    return manager.getContextData().getMaxHandshakeMessageSize()
    }

    public func getSessionToResume(): TlsSession {
    if (provClientEnableSessionResumption)        {
            ProvSSLSession availableSSLSession = sslParameters.getSessionToResume();
            if (null == availableSSLSession)
            {
                ProvSSLSessionContext sslSessionContext = manager.getContextData().getClientSessionContext();
                availableSSLSession = sslSessionContext.getSessionImpl(manager.getPeerHost(), manager.getPeerPort());
            }

            if (null != availableSSLSession)
            {
                TlsSession sessionToResume = availableSSLSession.getTlsSession();
                SessionParameters resumableSessionParameters = getResumableSessionParameters(availableSSLSession,
                    sessionToResume);
                if (null != resumableSessionParameters)
                {
                    this.sslSession = availableSSLSession;
                    if (!manager.getEnableSessionCreation())
                    {
                         // If session creation is disabled, only offer the session cipher suite.
                        this.cipherSuites = new int[]{ resumableSessionParameters.getCipherSuite() {
        };
                    }
                    return sessionToResume;
                }
            }
    }
    JsseUtils.checkSessionCreationEnabled(manager)
    return null
    }

    public func notifyAlertRaised(alertLevel: Int16, alertDescription: Int16, message: String, cause: Error) {
    super.notifyAlertRaised(alertLevel, alertDescription, message, cause)
    let level: Level = (if(alertLevel == AlertLevel.warning) { Level.FINE } else { (if(alertDescription == AlertDescription.internal_error) { Level.WARNING } else { Level.INFO }) })
    if (LOG.isLoggable(level))        {
            String msg = JsseUtils.getAlertRaisedLogMessage(clientID, alertLevel, alertDescription);
            if (message != null)
            {
                msg = msg + ": " + message;
            }

            LOG.log(level, msg, cause) {
    }
    }

    public func notifyAlertReceived(alertLevel: Int16, alertDescription: Int16) {
    super.notifyAlertReceived(alertLevel, alertDescription)
    let level: Level = (if(alertLevel == AlertLevel.warning) { Level.FINE } else { Level.INFO })
    if (LOG.isLoggable(level))        {
            String msg = JsseUtils.getAlertReceivedLogMessage(clientID, alertLevel, alertDescription);

            LOG.log(level, msg) {
    }
    }

    public func notifyConnectionClosed() {
    super.notifyConnectionClosed()
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " disconnected from " + JsseUtils.getPeerReport(manager)) {
    }
    }

    public func notifyHandshakeBeginning() {
    super.notifyHandshakeBeginning()
    let contextData: ContextData = manager.getContextData()
    var activeProtocolVersions: Array<ProtocolVersion>
    if (context.getSecurityParametersHandshake().isRenegotiating())        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " renegotiating connection to " + JsseUtils.getPeerReport(manager));
            }

            activeProtocolVersions = context.getSecurityParametersConnection().getNegotiatedVersion().only() {
    }
    else        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " opening connection to " + JsseUtils.getPeerReport(manager));
            }

            activeProtocolVersions = contextData.getActiveProtocolVersions(sslParameters);
        }
    this.protocolVersions = activeProtocolVersions
    this.cipherSuites = contextData.getActiveCipherSuites(getCrypto(), sslParameters, activeProtocolVersions)
    jsseSecurityParameters.namedGroups = contextData.getNamedGroupsClient(sslParameters, activeProtocolVersions)
    jsseSecurityParameters.signatureSchemes = contextData.getSignatureSchemesClient(sslParameters,            activeProtocolVersions, jsseSecurityParameters.namedGroups)
    }

    public func notifyHandshakeComplete() {
    super.notifyHandshakeComplete()
    this.handshakeComplete = true
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " established connection with " + JsseUtils.getPeerReport(manager)) {
    }
    let connectionTlsSession: TlsSession = context.getSession()
    if (null == sslSession || sslSession.getTlsSession() != connectionTlsSession)        {
            ProvSSLSessionContext sslSessionContext = manager.getContextData().getClientSessionContext();
            String peerHost = manager.getPeerHost();
            int peerPort = manager.getPeerPort();
            JsseSessionParameters jsseSessionParameters = new JsseSessionParameters(
                sslParameters.getEndpointIdentificationAlgorithm(), null);
            // TODO[tls13] Resumption/PSK
            boolean addToCache = provClientEnableSessionResumption && !TlsUtils.isTLSv13(context);

            this.sslSession = sslSessionContext.reportSession(manager.getBCHandshakeSessionImpl(), peerHost, peerPort,
                connectionTlsSession, jsseSessionParameters, addToCache) {
    }
    manager.notifyHandshakeComplete(new ProvSSLConnection(this))
    }

    public func notifySecureRenegotiation(secureRenegotiation: Bool) {
    if (!secureRenegotiation)        {
            boolean allowLegacyHelloMessages = PropertyUtils.getBooleanSystemProperty(
                "sun.security.ssl.allowLegacyHelloMessages", true);

            if (!allowLegacyHelloMessages)
            {
                throw new TlsFatalAlert(AlertDescription.handshake_failure) {
        ;
            }
    }
    }

    public func notifySelectedCipherSuite(selectedCipherSuite: Int64) {
    final ContextData contextData = manager.getContextData()
    let selectedCipherSuiteName: String = contextData.validateNegotiatedCipherSuite(sslParameters, selectedCipherSuite)
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " notified of selected cipher suite: " + selectedCipherSuiteName) {
    }
    super.notifySelectedCipherSuite(selectedCipherSuite)
    }

    public func notifyServerVersion(serverVersion: ProtocolVersion) {
    let serverVersionName: String = manager.getContextData().validateNegotiatedProtocol(sslParameters,            serverVersion)
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " notified of selected protocol version: " + serverVersionName) {
    }
    super.notifyServerVersion(serverVersion)
    }

    public func notifySessionToResume(session: TlsSession) {
    if (null == session)        {
            JsseUtils.checkSessionCreationEnabled(manager) {
    }
    super.notifySessionToResume(session)
    }

    public func notifySessionID(sessionID: Array<Int8>) {
    final boolean isResumed = !TlsUtils.isNullOrEmpty(sessionID) && null != sslSession            && Arrays.areEqual(sessionID, sslSession.getId())
    if (isResumed)        {
            if (LOG.isLoggable(Level.FINE))
            {
                // -DM Hex.toHexString
                LOG.fine(clientID + ": Server resumed session: " + Hex.toHexString(sessionID)) {
        ;
            }
    }
    else        {
            this.sslSession = null;

            if (LOG.isLoggable(Level.FINE))
            {
                if (TlsUtils.isNullOrEmpty(sessionID))
                {
                    LOG.fine(clientID + ": Server did not specify a session ID");
                }
                else
                {
                    // -DM Hex.toHexString
                    LOG.fine(clientID + ": Server specified new session: " + Hex.toHexString(sessionID));
                }
            }

            JsseUtils.checkSessionCreationEnabled(manager);
        }
    manager.notifyHandshakeSession(manager.getContextData().getClientSessionContext(),            context.getSecurityParametersHandshake(), jsseSecurityParameters, sslSession)
    }

    public func processServerExtensions(serverExtensions: Hashtable) {
    super.processServerExtensions(serverExtensions)
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    if (null != securityParameters.getClientServerNames())        {
            boolean sniAccepted = TlsExtensionsUtils.hasServerNameExtensionServer(serverExtensions);

            if (LOG.isLoggable(Level.FINER))
            {
                LOG.finer(clientID + ": Server accepted SNI?: " + sniAccepted) {
        ;
            }
    }
    }

    public func requiresCloseNotify(): Bool {
    return JsseUtils.requireCloseNotify()
    }

    public func requiresExtendedMasterSecret(): Bool {
    return !JsseUtils.allowLegacyMasterSecret()
    }

    public func shouldUseCompatibilityMode(): Bool {
    return JsseUtils.useCompatibilityMode()
    }

    public func shouldUseExtendedMasterSecret(): Bool {
    return JsseUtils.useExtendedMasterSecret()
    }

    public func getKeyTypesLegacy(certificateTypes: Array<Int16>): Array<String> {
    let keyTypes: Array<String> = Array<String>(certificateTypes.size)
    for (i in 0..certificateTypes.size) {
        // TODO[jsse] Need to also take notice of certificateRequest.getSupportedSignatureAlgorithms(), if present
        keyTypes[i] = JsseUtils.getKeyTypeLegacyClient(certificateTypes[i])
    }
    return keyTypes
    }

    public func getResumableSessionParameters(provSSLSession: ProvSSLSession, tlsSession: TlsSession): SessionParameters {
    if (null == tlsSession || !tlsSession.isResumable()) {
        return null
    }
    // TODO[resumption] Avoid the copy somehow?
    somehow?        SessionParameters sessionParameters = tlsSession.exportSessionParameters()
    {
            if (null == sessionParameters ||
                !Arrays.contains(getCipherSuites(), sessionParameters.getCipherSuite()))
            {
                return null;
            }

            ProtocolVersion sessionVersion = sessionParameters.getNegotiatedVersion();
            if (!ProtocolVersion.contains(getProtocolVersions(), sessionVersion))
            {
                return null;
            }

            // TODO[tls13] Resumption/PSK 
            if (TlsUtils.isTLSv13(sessionVersion))
            {
                return null;
            }
        }
    {
            String connectionEndpointID = sslParameters.getEndpointIdentificationAlgorithm();
            if (null != connectionEndpointID)
            {
                JsseSessionParameters jsseSessionParameters = provSSLSession.getJsseSessionParameters();
                String sessionEndpointID = jsseSessionParameters.getEndpointIDAlgorithm();
                if (!connectionEndpointID.equalsIgnoreCase(sessionEndpointID))
                {
                    if (LOG.isLoggable(Level.FINER))
                    {
                        LOG.finer(clientID + ": Session not resumable - endpoint ID algorithm mismatch; connection: "
                            + connectionEndpointID + ", session: " + sessionEndpointID);
                    }
                    return null;
                }
            }
        }
    return sessionParameters
    }

    public func selectClientCredentials12(issuers: Array<Principal>, certificateTypes: Array<Int16>): TlsCredentials {
    // * RFC 5246 7.4.4 The end-entity certificate provided by the client MUST contain a key that
         * is compatible with certificate_types. If the key is a signature key, it MUST be usable
         * with some hash/signature algorithm pair in supported_signature_algorithms.
    // PerConnection signatureSchemes = jsseSecurityParameters.signatureSchemes;
    let keyTypeMap: LinkedHashMap<String, SignatureSchemeInfo> = new LinkedHashMap<String, SignatureSchemeInfo>()
    while (if (keyTypeMap.containsKey(keyType))
            {
                continue) {
        let certificateType: Int16 = SignatureAlgorithm.getClientCertificateType(signatureAlgorithm)
        if (certificateType < 0 || !Arrays.contains(certificateTypes, certificateType)) {
            continue
        }
        if (!signatureSchemeInfo.isSupportedPre13() ||                !signatureSchemes.hasLocalSignatureScheme(signatureSchemeInfo)) {
            continue
        }
        keyTypeMap.put(keyType, signatureSchemeInfo)
        }

            short signatureAlgorithm = signatureSchemeInfo.getSignatureAlgorithm(
    }
    if (keyTypeMap.size == 0)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " (1.2) found no usable signature schemes") {
        ;
            }
            return null
    }
    let keyTypes: Array<String> = keyTypeMap.keys.toArray(TlsUtils.EMPTY_STRINGS)
    let x509Key: BCX509Key = manager.chooseClientKey(keyTypes, issuers)
    if (null == x509Key)        {
            handleKeyManagerMisses(keyTypeMap, null);
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " (1.2) did not select any credentials") {
        ;
            }
            return null
    }
    let selectedKeyType: String = x509Key.getKeyType()
    handleKeyManagerMisses(keyTypeMap, selectedKeyType)
    let selectedSignatureSchemeInfo: SignatureSchemeInfo = keyTypeMap[selectedKeyType]
    if (null == selectedSignatureSchemeInfo)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, "Key manager returned invalid key type") {
    }
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " (1.2) selected credentials for signature scheme '" + selectedSignatureSchemeInfo
                + "' (keyType '" + selectedKeyType + "'), with private key algorithm '"
                + JsseUtils.getPrivateKeyAlgorithm(x509Key.getPrivateKey()) + "'") {
    }
    return JsseUtils.createCredentialedSigner(context, getCrypto(), x509Key,            selectedSignatureSchemeInfo.getSignatureAndHashAlgorithm())
    }

    public func selectClientCredentials13(issuers: Array<Principal>, certificateRequestContext: Array<Int8>): TlsCredentials {
    let signatureSchemes: PerConnection = jsseSecurityParameters.signatureSchemes
    let keyTypeMap: LinkedHashMap<String, SignatureSchemeInfo> = new LinkedHashMap<String, SignatureSchemeInfo>()
    while (if (keyTypeMap.containsKey(keyType))
            {
                continue) {
        ||                !signatureSchemes.hasLocalSignatureScheme(signatureSchemeInfo))            {
                continue;
            }
        keyTypeMap.put(keyType, signatureSchemeInfo)
        }

            if (!signatureSchemeInfo.isSupportedPost13(
    }
    if (keyTypeMap.size == 0)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " (1.3) found no usable signature schemes") {
        ;
            }
            return null
    }
    let keyTypes: Array<String> = keyTypeMap.keys.toArray(TlsUtils.EMPTY_STRINGS)
    let x509Key: BCX509Key = manager.chooseClientKey(keyTypes, issuers)
    if (null == x509Key)        {
            handleKeyManagerMisses(keyTypeMap, null);
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(clientID + " (1.3) did not select any credentials") {
        ;
            }
            return null
    }
    let selectedKeyType: String = x509Key.getKeyType()
    handleKeyManagerMisses(keyTypeMap, selectedKeyType)
    let selectedSignatureSchemeInfo: SignatureSchemeInfo = keyTypeMap[selectedKeyType]
    if (null == selectedSignatureSchemeInfo)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, "Key manager returned invalid key type") {
    }
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(clientID + " (1.3) selected credentials for signature scheme '" + selectedSignatureSchemeInfo
                + "' (keyType '" + selectedKeyType + "'), with private key algorithm '"
                + JsseUtils.getPrivateKeyAlgorithm(x509Key.getPrivateKey()) + "'") {
    }
    return JsseUtils.createCredentialedSigner13(context, getCrypto(), x509Key,            selectedSignatureSchemeInfo.getSignatureAndHashAlgorithm(), certificateRequestContext)
    }

    public func selectClientCredentialsLegacy(issuers: Array<Principal>, certificateTypes: Array<Int16>): TlsCredentials {
    let keyTypes: Array<String> = getKeyTypesLegacy(certificateTypes)
    if (keyTypes.size < 1) {
        return null
    }
    let x509Key: BCX509Key = manager.chooseClientKey(keyTypes, issuers)
    if (null == x509Key) {
        return null
    }
    return JsseUtils.createCredentialedSigner(context, getCrypto(), x509Key, null)
    }

    public func handleKeyManagerMisses(keyTypeMap: SignatureSchemeInfo>, selectedKeyType: String) {
    while (if (keyType == selectedKeyType)
            {
                break) {
        )            {
                SignatureSchemeInfo signatureSchemeInfo = entry.getValue();

                LOG.finer(clientID + " found no credentials for signature scheme '" + signatureSchemeInfo
                    + "' (keyType '" + keyType + "')");
            }
        }

            if (LOG.isLoggable(Level.FINER
    }
    }

}