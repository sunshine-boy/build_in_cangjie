// ProvTlsServer.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvTlsServer
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::x500::X500Name
use bouncycastle::jsse::BCSNIMatcher
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCX509Key
use bouncycastle::jsse::provider::SignatureSchemeInfo::PerConnection
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::AlertLevel
use bouncycastle::tls::Certificate
use bouncycastle::tls::CertificateRequest
use bouncycastle::tls::CertificateStatus
use bouncycastle::tls::ClientCertificateType
use bouncycastle::tls::DefaultTlsServer
use bouncycastle::tls::KeyExchangeAlgorithm
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolName
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::ServerName
use bouncycastle::tls::SessionParameters
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsContext
use bouncycastle::tls::TlsCredentials
use bouncycastle::tls::TlsDHUtils
use bouncycastle::tls::TlsExtensionsUtils
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsSession
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::TrustedAuthority
use bouncycastle::tls::crypto::DHGroup
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::math
use std::security

class ProvTlsServer {

    static public func getDefaultDHEParameters(): Array<DHGroup> {
    let propertyValue: String = PropertyUtils.getStringSecurityProperty(PROPERTY_DEFAULT_DHE_PARAMETERS)
    if (null == propertyValue) {
        return null
    }
    let input: String = JsseUtils.stripDoubleQuotes(JsseUtils.removeAllWhitespace(propertyValue))
    let limit: Int64 = input.size
    if (limit < 1) {
        return null
    }
    let dhGroups: DHGroup = ArrayList()
    let outerComma: Int64 = -1
    while (true) {
        let openBrace: Int64 = outerComma + 1
        if (openBrace >= limit || '{' != input[openBrace]) {
            break
        }
        let modulus: Int64 = openBrace + 1
        let innerComma: Int64 = input.indexOf(',', modulus)
        if (innerComma <= modulus) {
            break
        }
        let generator: Int64 = innerComma + 1
        let closeBrace: Int64 = input.indexOf('}', generator)
        if (closeBrace <= generator) {
            break
        }
        try            {
                BigInteger p = parseDHParameter(input, modulus, innerComma);
                BigInteger g = parseDHParameter(input, generator, closeBrace);

                DHGroup dhGroup = TlsDHUtils.getStandardGroupForDHParameters(p, g);
                if (null != dhGroup)
                {
                    dhGroups.append(dhGroup);
                }
                else if (!p.isProbablePrime(120))
                {
                    LOG.log(Level.WARNING, "Non-prime modulus ignored in security property ["
                        + PROPERTY_DEFAULT_DHE_PARAMETERS + "]: " + p.toString(16));
                }
                else
                {
                    dhGroups.append(new DHGroup(p, null, g, 0));
                }
            }
        catch (Exception e)            {
                break;
            }
        outerComma = closeBrace + 1
        if (outerComma >= limit)            {
                DHGroup[] result = dhGroups.toArray(new DHGroup[dhGroups.size]);
                java.util.sort(result, new Comparator<DHGroup>()
                {
                    public int compare(DHGroup a, DHGroup b)
                    {
                        return a.getP().bitLength() - b.getP().bitLength();
                    }
                }) {
            ;
                return result
        }
        if (!(',' == input[outerComma])) {
            break
        }
    }
    LOG.log(Level.WARNING, "Invalid syntax for security property [" + PROPERTY_DEFAULT_DHE_PARAMETERS + "]")
    return null
    }

    public func compare(a: DHGroup, b: DHGroup): Int64 {
    return a.getP().bitLength() - b.getP().bitLength()
    }

    static public func parseDHParameter(s: String, beginIndex: Int64, endIndex: Int64): BigInt {
    return BigInt(s.slice(beginIndex, endIndex), 16)
    }

    public func getID(): String {
    return serverID
    }

    public func getSession(): ProvSSLSession {
    return sslSession
    }

    public func getTlsContext(): TlsContext {
    return context
    }

    public func allowCertificateStatus(): Bool {
    return provServerEnableStatusRequest
    }

    public func allowMultiCertStatus(): Bool {
    return provServerEnableStatusRequest
    }

    public func allowTrustedCAIndication(): Bool {
    return null != jsseSecurityParameters.trustedIssuers
    }

    public func getDetailMessageNoCipherSuite(): String {
    // CAUTION: Required for Common Criteria
    Criteria        StringBuilder sb = new StringBuilder(serverID)
    let offered: Array<Int64> = offeredCipherSuites
    if (TlsUtils.isNullOrEmpty(offered))        {
            sb.append(" found no selectable cipher suite because none were offered.") {
    }
    else        {
            sb.append(" found no selectable cipher suite among the ");
            sb.append(offered.size);
            sb.append(" offered: ");
            sb.append('[');
            JsseUtils.appendCipherSuiteDetail(sb, offered[0]);

            for (int i = 1; i < offered.size; ++i)
            {
                sb.append(", ");
                JsseUtils.appendCipherSuiteDetail(sb, offered[i]);
            }

            sb.append(']');
        }
    return sb.toString()
    }

    public func getMaximumNegotiableCurveBits(): Int64 {
    NamedGroupInfo.DefaultedResult maxBitsResult = NamedGroupInfo.getMaximumBitsServerECDH(            jsseSecurityParameters.namedGroups)
    let maxBits: Int64 = maxBitsResult.getResult()
    return maxBits
    }

    public func getMaximumNegotiableFiniteFieldBits(): Int64 {
    NamedGroupInfo.DefaultedResult maxBitsResult = NamedGroupInfo.getMaximumBitsServerFFDHE(            jsseSecurityParameters.namedGroups)
    let maxBits: Int64 = maxBitsResult.getResult()
    if (maxBitsResult.isDefaulted() &&            !TlsUtils.isNullOrEmpty(provServerDefaultDHEParameters) &&            !manager.getContextData().isFipsMode())        {
            DHGroup largest = provServerDefaultDHEParameters[provServerDefaultDHEParameters.size - 1];
            maxBits = max(maxBits, largest.getP().bitLength()) {
    }
    return (if(maxBits >= provEphemeralDHKeySize) { maxBits } else { 0 })
    }

    public func getProtocolNames(): Vector<ProtocolName> {
    return JsseUtils.getProtocolNames(sslParameters.getApplicationProtocols())
    }

    public func getSupportedCipherSuites(): Array<Int64> {
    return manager.getContextData().getActiveCipherSuites(getCrypto(), sslParameters, getProtocolVersions())
    }

    public func getSupportedVersions(): Array<ProtocolVersion> {
    return manager.getContextData().getActiveProtocolVersions(sslParameters)
    }

    public func preferLocalCipherSuites(): Bool {
    return sslParameters.getUseCipherSuitesOrder()
    }

    public func preferLocalSupportedGroups(): Bool {
    return sslParameters.getUseNamedGroupsOrder()
    }

    public func selectCipherSuite(cipherSuite: Int64): Bool {
    var cipherSuiteCredentials: TlsCredentials? = null
    let keyExchangeAlgorithm: Int64 = TlsUtils.getKeyExchangeAlgorithm(cipherSuite)
    if (!KeyExchangeAlgorithm.isAnonymous(keyExchangeAlgorithm))        {
            cipherSuiteCredentials = selectCredentials(jsseSecurityParameters.trustedIssuers, keyExchangeAlgorithm);

            if (null == cipherSuiteCredentials)
            {
                String cipherSuiteName = ProvSSLContextSpi.getCipherSuiteName(cipherSuite);
                if (LOG.isLoggable(Level.FINER))
                {
                    LOG.finer(serverID + " found no credentials for cipher suite: " + cipherSuiteName) {
        ;
                }
                return false;
            }
    }
    this.selectedCipherSuite = cipherSuite
    this.credentials = cipherSuiteCredentials
    return true
    }

    public func getDHConfig(): TlsDHConfig {
    let minimumFiniteFieldBits: Int64 = TlsDHUtils.getMinimumFiniteFieldBits(selectedCipherSuite)
    minimumFiniteFieldBits = max(minimumFiniteFieldBits, provEphemeralDHKeySize)
    NamedGroupInfo.DefaultedResult namedGroupResult = NamedGroupInfo.selectServerFFDHE(            jsseSecurityParameters.namedGroups, minimumFiniteFieldBits)
    let namedGroup: Int64 = namedGroupResult.getResult()
    if (namedGroupResult.isDefaulted() &&            !TlsUtils.isNullOrEmpty(provServerDefaultDHEParameters) &&            !manager.getContextData().isFipsMode())        {
            for (DHGroup dhGroup : provServerDefaultDHEParameters)
            {
                int bits = dhGroup.getP().bitLength();
                if (bits >= minimumFiniteFieldBits)
                {
                    if (namedGroup < 0 || bits <= NamedGroup.getFiniteFieldBits(namedGroup))
                    {
                        return new TlsDHConfig(dhGroup) {
        ;
                    }
                    break;
                }
            }
    }
    return TlsDHUtils.createNamedDHConfig(context, namedGroup)
    }

    public func selectDH(minimumFiniteFieldBits: Int64): Int64 {
    throw Error()
    }

    public func selectDHDefault(minimumFiniteFieldBits: Int64): Int64 {
    throw Error()
    }

    public func selectECDH(minimumCurveBits: Int64): Int64 {
    return NamedGroupInfo.selectServerECDH(jsseSecurityParameters.namedGroups, minimumCurveBits).getResult()
    }

    public func selectECDHDefault(minimumCurveBits: Int64): Int64 {
    throw Error()
    }

    public func selectProtocolName(): ProtocolName {
    if (null == sslParameters.getEngineAPSelector() && null == sslParameters.getSocketAPSelector())        {
            return super.selectProtocolName() {
    }
    @SuppressWarnings("unchecked")        Vector<ProtocolName> applicationProtocols = clientProtocolNames
    let protocols: String = JsseUtils.getProtocolNames(applicationProtocols)
    let protocol: String = manager.selectApplicationProtocol(Collections.unmodifiableList(protocols))
    if (null == protocol)        {
            throw new TlsFatalAlert(AlertDescription.no_application_protocol) {
    }
    else if (protocol.size < 1)        {
            return null;
        }
    else if (!protocols.contains(protocol))        {
            throw new TlsFatalAlert(AlertDescription.no_application_protocol);
        }
    return ProtocolName.asUtf8Encoding(protocol)
    }

    public func shouldSelectProtocolNameEarly(): Bool {
    return null == sslParameters.getEngineAPSelector() && null == sslParameters.getSocketAPSelector()
    }

    public func allowLegacyResumption(): Bool {
    return JsseUtils.allowLegacyResumption()
    }

    public func getMaxCertificateChainLength(): Int64 {
    return JsseUtils.getMaxInboundCertChainLenServer()
    }

    public func getHandshakeTimeoutMillis(): Int64 {
    return manager.getContextData().getHandshakeTimeoutMillis()
    }

    public func getMaxHandshakeMessageSize(): Int64 {
    return manager.getContextData().getMaxHandshakeMessageSize()
    }

    public func isHandshakeComplete(): Bool {
    return handshakeComplete
    }

    public func getCredentials(): TlsCredentials {
    if (credentials == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return credentials
    }

    public func getCertificateRequest(): CertificateRequest {
    if (!isClientAuthEnabled()) {
        return null
    }
    final ContextData contextData = manager.getContextData()
    final ProtocolVersion negotiatedVersion = context.getServerVersion()
    let serverSigAlgs: Vector<SignatureAndHashAlgorithm> = jsseSecurityParameters.signatureSchemes.getLocalSignatureAndHashAlgorithms()
    var certificateAuthorities: Vector<X500Name>? = null
    if (provServerEnableCA)        {
            certificateAuthorities = JsseUtils.getCertificateAuthorities(contextData.getX509TrustManager()) {
    }
    if (TlsUtils.isTLSv13(negotiatedVersion))        {
            /*
             * TODO[tls13] RFC 8446 4.4.2.1. A server MAY request that a client present an OCSP response
             * with its certificate by sending an empty "status_request" extension in its
             * CertificateRequest message.
             */

            /*
             * RFC 8446 4.3.2. This field SHALL be zero length unless used for the post-handshake
             * authentication exchanges [..].
             */
            byte[] certificateRequestContext = TlsUtils.EMPTY_BYTES;

            Vector<SignatureAndHashAlgorithm> serverSigAlgsCert =
                jsseSecurityParameters.signatureSchemes.getLocalSignatureAndHashAlgorithmsCert();

            if (serverSigAlgsCert == null && !provServerOmitSigAlgsCert)
            {
                serverSigAlgsCert = jsseSecurityParameters.signatureSchemes.getLocalSignatureAndHashAlgorithms();
            }

            return new CertificateRequest(certificateRequestContext, serverSigAlgs, serverSigAlgsCert,
                certificateAuthorities) {
    }
    // TODO[jsse] These should really be based on TlsCrypto support
    o support        short[] certificateTypes = new short[]{ ClientCertificateType.ecdsa_sign,
            ClientCertificateType.rsa_sign, ClientCertificateType.dss_sign }
    return CertificateRequest(certificateTypes, serverSigAlgs, certificateAuthorities)
    }

    public func getCertificateStatus(): CertificateStatus {
    // TODO[jsse] Support status_request and status_request_v2 extensions
    //        SecurityParameters securityParameters = context.getSecurityParametersHandshake();
    //        int statusRequestVersion = securityParameters.getStatusRequestVersion();
    //
    //        if (statusRequestVersion == 2)
    //        {
    //            int count = statusRequestV2.size();
    //            for (int i = 0; i < count; ++i)
    //            {
    //                CertificateStatusRequestItemV2 item = (CertificateStatusRequestItemV2)statusRequestV2.get(i);
    //                short statusType = item.getStatusType();
    //                if (CertificateStatusType.ocsp_multi == statusType)
    //                {
    //                    int chainLength = credentials.getCertificate().getLength();
    //                    Vector ocspResponseList = new Vector(chainLength);
    //                    for (int j = 0; j < chainLength; ++j)
    //                    {
    //                        // TODO Actual OCSP response
    //                        ocspResponseList.add(null);
    //                    }
    //
    //                    return new CertificateStatus(CertificateStatusType.ocsp_multi, ocspResponseList);
    //                }
    //                else if (CertificateStatusType.ocsp == statusType)
    //                {
    //                    // TODO Actual OCSP response
    //                    OCSPResponse ocspResponse;
    //
    //                    return new CertificateStatus(CertificateStatusType.ocsp, ocspResponse);
    //                }
    //            }
    //        }
    //        else if (statusRequestVersion == 1)
    //        {
    //            if (CertificateStatusType.ocsp == certificateStatusRequest.getStatusType())
    //            {
    //                OCSPStatusRequest ocspStatusRequest = certificateStatusRequest.getOCSPStatusRequest();
    //
    //                @SuppressWarnings("unchecked")
    //                Vector<ResponderID> responderIDList = ocspStatusRequest.getResponderIDList();
    //                Extensions requestExtensions = ocspStatusRequest.getRequestExtensions();
    //
    //                X509Certificate eeCert = JsseUtils.getEndEntity(getCrypto(), credentials.getCertificate());
    //
    //                // ...
    //            }
    //        }
    tensions        return null
    }

    public func getCrypto(): JcaTlsCrypto {
    return manager.getContextData().getCrypto()
    }

    public func getSupportedGroups(): Array<Int64> {
    // Setup the local supported groups
    d groups        {
            ContextData contextData = manager.getContextData();
            ProtocolVersion negotiatedVersion = context.getServerVersion();

            jsseSecurityParameters.namedGroups = contextData.getNamedGroupsServer(sslParameters, negotiatedVersion);
        }
    return NamedGroupInfo.getSupportedGroupsLocalServer(jsseSecurityParameters.namedGroups)
    }

    public func getSelectedCipherSuite(): Int64 {
    final ContextData contextData = manager.getContextData()
    final SecurityParameters securityParameters = context.getSecurityParametersHandshake()
    // Set up the peer supported groups
    ed groups        {
            int[] clientSupportedGroups = securityParameters.getClientSupportedGroups();

            jsseSecurityParameters.namedGroups.notifyPeerData(clientSupportedGroups);
        }
    // Setup the local supported signature schemes
    schemes          {
            ProtocolVersion negotiatedVersion = context.getServerVersion();

            // TODO[jsse] May want this selection to depend on the peer's supported_groups
            jsseSecurityParameters.signatureSchemes = contextData.getSignatureSchemesServer(sslParameters,
                negotiatedVersion, jsseSecurityParameters.namedGroups);
        }

        // Setup the peer supported signature schemes  
        {
            @SuppressWarnings("unchecked")
            Vector<SignatureAndHashAlgorithm> clientSigAlgs = (Vector<SignatureAndHashAlgorithm>)
                securityParameters.getClientSigAlgs();
            @SuppressWarnings("unchecked")
            Vector<SignatureAndHashAlgorithm> clientSigAlgsCert = (Vector<SignatureAndHashAlgorithm>)
                securityParameters.getClientSigAlgsCert();

            /*
             * TODO[tls13] Legacy schemes (cert-only for TLS 1.3) complicate these conversions. Consider which
             * (if any) of these should be constrained by locally enabled schemes (especially once
             * jdk.tls.signatureSchemes support added).
             */
            List<SignatureSchemeInfo> peerSigSchemes = contextData.getSignatureSchemes(clientSigAlgs);
            List<SignatureSchemeInfo> peerSigSchemesCert = null;
            if (clientSigAlgsCert != clientSigAlgs)
            {
                peerSigSchemesCert = contextData.getSignatureSchemes(clientSigAlgsCert);
            }

            jsseSecurityParameters.signatureSchemes.notifyPeerData(peerSigSchemes, peerSigSchemesCert);

            if (LOG.isLoggable(Level.FINEST))
            {
                {
                    String title = serverID + " peer signature_algorithms";
                    LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemes));
                }

                if (peerSigSchemesCert != null)
                {
                    String title = serverID + " peer signature_algorithms_cert";
                    LOG.finest(JsseUtils.getSignatureAlgorithmsReport(title, peerSigSchemesCert));
                }
            }
        }

        if (DummyX509KeyManager.INSTANCE == contextData.getX509KeyManager())
        {
            // We don't support anonymous cipher suites, so there has to be a (real) key manager
            throw new TlsFatalAlert(AlertDescription.handshake_failure);
        }
    keyManagerMissCache = HashSet()
    let selectedCipherSuite: Int64 = super.getSelectedCipherSuite()
    keyManagerMissCache = null
    let selectedCipherSuiteName: String = contextData.validateNegotiatedCipherSuite(sslParameters, selectedCipherSuite)
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(serverID + " selected cipher suite: " + selectedCipherSuiteName) {
    }
    return selectedCipherSuite
    }

    public func getServerExtensions(): byte[]> {
    super.getServerExtensions()
    // * RFC 6066 When resuming a session, the server MUST NOT include a server_name extension
         * in the server hello.
    // if (null != matchedSNIServerName)        {
            // TODO[tls13] Resumption/PSK. SNI is always negotiated per-connection in TLS 1.3
            TlsExtensionsUtils.addServerNameExtensionServer(serverExtensions);
        }
    @SuppressWarnings("unchecked")        Hashtable<Integer, byte[]> result = serverExtensions
    return result
    }

    public func getSessionToResume(sessionID: Array<Int8>): TlsSession {
    let sslSessionContext: ProvSSLSessionContext = manager.getContextData().getServerSessionContext()
    if (provServerEnableSessionResumption)        {
            ProvSSLSession availableSSLSession = sslSessionContext.getSessionImpl(sessionID);

            if (null != availableSSLSession)
            {
                TlsSession sessionToResume = availableSSLSession.getTlsSession();
                if (isResumable(availableSSLSession, sessionToResume)) {
        this.sslSession = availableSSLSession;
                    return sessionToResume;
                }
            }
    }
    JsseUtils.checkSessionCreationEnabled(manager)
    return null
    }

    public func getNewSessionID(): Array<Int8> {
    // TODO[tls13] Resumption/PSK
    tion/PSK        if (!provServerEnableSessionResumption || TlsUtils.isTLSv13(context))        {
            return null;
        }
    return context.getNonceGenerator().generateNonce(32)
    }

    public func notifySession(session: TlsSession) {
    let sessionID: Array<Int8> = session.getSessionID()
    let isResumed: Bool = (null != sslSession && sslSession.getTlsSession() == session)
    if (isResumed)        {
            if (LOG.isLoggable(Level.FINE))
            {
                // -DM Hex.toHexString
                LOG.fine(serverID + " resumed session: " + Hex.toHexString(sessionID)) {
        ;
            }
    }
    else        {
            this.sslSession = null;

            if (LOG.isLoggable(Level.FINE))
            {
                if (TlsUtils.isNullOrEmpty(sessionID))
                {
                    LOG.fine(serverID + " did not specify a session ID");
                }
                else
                {
                    // -DM Hex.toHexString
                    LOG.fine(serverID + " specified new session: " + Hex.toHexString(sessionID));
                }
            }

            JsseUtils.checkSessionCreationEnabled(manager);
        }
    manager.notifyHandshakeSession(manager.getContextData().getServerSessionContext(),            context.getSecurityParametersHandshake(), jsseSecurityParameters, sslSession)
    }

    public func notifyAlertRaised(alertLevel: Int16, alertDescription: Int16, message: String, cause: Error) {
    let level: Level = (if(alertLevel == AlertLevel.warning) { Level.FINE } else { (if(alertDescription == AlertDescription.internal_error) { Level.WARNING } else { Level.INFO }) })
    if (LOG.isLoggable(level))        {
            String msg = JsseUtils.getAlertRaisedLogMessage(serverID, alertLevel, alertDescription);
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
            String msg = JsseUtils.getAlertReceivedLogMessage(serverID, alertLevel, alertDescription);

            LOG.log(level, msg) {
    }
    }

    public func getServerVersion(): ProtocolVersion {
    let serverVersion: ProtocolVersion = super.getServerVersion()
    let serverVersionName: String = manager.getContextData().validateNegotiatedProtocol(sslParameters,            serverVersion)
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(serverID + " selected protocol version: " + serverVersionName) {
    }
    return serverVersion
    }

    public func notifyClientCertificate(clientCertificate: Certificate) {
    // NOTE: This method isn't called unless we returned non-null from getCertificateRequest() earlier
    earlier        if (!isClientAuthEnabled())        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    if (null == clientCertificate || clientCertificate.size == 0)        {
            if (sslParameters.getNeedClientAuth())
            {
                short alertDescription = TlsUtils.isTLSv13(context)
                    ?   AlertDescription.certificate_required
                    :   AlertDescription.handshake_failure;

                throw new TlsFatalAlert(alertDescription) {
        ;
            }
    }
    else        {
            X509Certificate[] chain = JsseUtils.getX509CertificateChain(getCrypto(), clientCertificate);

            /*
             * We never try to continue the handshake with an untrusted client certificate (although it could
             * be an option if we only "want" client-auth, rather than "need".
             * 
             * NOTE: The 'authType' parameter is a dummy value not used by trust managers.
             */
            manager.checkClientTrusted(chain, "TLS-client-auth");
        }
    }

    public func notifyConnectionClosed() {
    super.notifyConnectionClosed()
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(serverID + " disconnected from " + JsseUtils.getPeerReport(manager)) {
    }
    }

    public func notifyHandshakeBeginning() {
    super.notifyHandshakeBeginning()
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(serverID + " accepting connection from " + JsseUtils.getPeerReport(manager)) {
    }
    }

    public func notifyHandshakeComplete() {
    super.notifyHandshakeComplete()
    this.handshakeComplete = true
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine(serverID + " established connection with " + JsseUtils.getPeerReport(manager)) {
    }
    let connectionTlsSession: TlsSession = context.getSession()
    if (null == sslSession || sslSession.getTlsSession() != connectionTlsSession)        {
            ProvSSLSessionContext sslSessionContext = manager.getContextData().getServerSessionContext();
            String peerHost = manager.getPeerHost();
            int peerPort = manager.getPeerPort();
            JsseSessionParameters jsseSessionParameters = new JsseSessionParameters(
                sslParameters.getEndpointIdentificationAlgorithm(), matchedSNIServerName);
            // TODO[tls13] Resumption/PSK
            boolean addToCache = provServerEnableSessionResumption && !TlsUtils.isTLSv13(context);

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

    public func processClientExtensions(clientExtensions: Hashtable) {
    super.processClientExtensions(clientExtensions)
    // * TODO[jsse] RFC 6066 A server that implements this extension MUST NOT accept the
         * request to resume the session if the server_name extension contains a different name.
    // @SuppressWarnings("unchecked")        Vector<ServerName> serverNameList = context.getSecurityParametersHandshake().getClientServerNames();
    if (null != serverNameList)        {
            Collection<BCSNIMatcher> sniMatchers = sslParameters.getSNIMatchers();
            if (null == sniMatchers || sniMatchers.size == 0)
            {
                if (LOG.isLoggable(Level.FINE))
                {
                    LOG.fine(serverID + " ignored SNI (no matchers specified)");
                }
            }
            else
            {
                this.matchedSNIServerName = JsseUtils.findMatchingSNIServerName(serverNameList, sniMatchers);
                if (null == matchedSNIServerName)
                {
                    throw new TlsFatalAlert(AlertDescription.unrecognized_name);
                }

                if (LOG.isLoggable(Level.FINE))
                {
                    LOG.fine(serverID + " accepted SNI: " + matchedSNIServerName) {
        ;
                }
            }
    }
    if (TlsUtils.isTLSv13(context))        {
            @SuppressWarnings("unchecked")
            Vector<X500Name> certificateAuthorities = TlsExtensionsUtils
                .getCertificateAuthoritiesExtension(clientExtensions);

            jsseSecurityParameters.trustedIssuers = JsseUtils.toX500Principals(certificateAuthorities) {
    }
    else        {
            if (provServerEnableTrustedCAKeys)
            {
                @SuppressWarnings("unchecked")
                Vector<TrustedAuthority> trustedCAKeys = this.trustedCAKeys;

                jsseSecurityParameters.trustedIssuers = JsseUtils.getTrustedIssuers(trustedCAKeys);
            }
        }
    }

    public func requiresCloseNotify(): Bool {
    return JsseUtils.requireCloseNotify()
    }

    public func requiresExtendedMasterSecret(): Bool {
    return !JsseUtils.allowLegacyMasterSecret()
    }

    public func shouldUseExtendedMasterSecret(): Bool {
    return JsseUtils.useExtendedMasterSecret()
    }

    public func isClientAuthEnabled(): Bool {
    return sslParameters.getNeedClientAuth() || sslParameters.getWantClientAuth()
    }

    public func isResumable(provSSLSession: ProvSSLSession, tlsSession: TlsSession): Bool {
    if (null == tlsSession || !tlsSession.isResumable()) {
        return false
    }
    {
            SecurityParameters securityParameters = context.getSecurityParametersHandshake();

            ProtocolVersion negotiatedVersion = securityParameters.getNegotiatedVersion();
            if (TlsUtils.isTLSv13(negotiatedVersion))
            {
                return false;
            }

            // TODO[resumption] Avoid the copy somehow?
            SessionParameters sessionParameters = tlsSession.exportSessionParameters();

            if (null == sessionParameters ||
                !negotiatedVersion == sessionParameters.getNegotiatedVersion() ||
                !Arrays.contains(getCipherSuites(), sessionParameters.getCipherSuite()) ||
                !Arrays.contains(offeredCipherSuites, sessionParameters.getCipherSuite()))
            {
                return false;
            }

            if (sslParameters.getNeedClientAuth() && sessionParameters.getPeerCertificate() == null)
            {
                return false;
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
                            LOG.finer(serverID + ": Session not resumable - endpoint ID algorithm mismatch; connection: "
                                + connectionEndpointID + ", session: " + sessionEndpointID);
                        }
                        return false;
                    }
                }
            }
        }
    {
            /*
             * TODO[tls13] RFC 8446 4.2.11. In TLS versions prior to TLS 1.3, the Server Name
             * Identification (SNI) value was intended to be associated with the session (Section 3
             * of [RFC6066]), with the server being required to enforce that the SNI value
             * associated with the session matches the one specified in the resumption handshake.
             * However, in reality the implementations were not consistent on which of two supplied
             * SNI values they would use, leading to the consistency requirement being de facto
             * enforced by the clients. In TLS 1.3, the SNI value is always explicitly specified in
             * the resumption handshake, and there is no need for the server to associate an SNI
             * value with the ticket. Clients, however, SHOULD store the SNI with the PSK to fulfill
             * the requirements of Section 4.6.1.
             */
            JsseSessionParameters jsseSessionParameters = provSSLSession.getJsseSessionParameters();

            BCSNIServerName connectionSNI = matchedSNIServerName;
            BCSNIServerName sessionSNI = jsseSessionParameters.getMatchedSNIServerName();

            if (!JsseUtils == connectionSNI, sessionSNI)
            {
                if (LOG.isLoggable(Level.FINEST))
                {
                    LOG.finest(serverID + ": Session not resumable - SNI mismatch; connection: " + connectionSNI
                        + ", session: " + sessionSNI);
                }
                return false;
            }
        }
    return true
    }

    public func selectCredentials(issuers: Array<Principal>, keyExchangeAlgorithm: Int64): TlsCredentials {
    match (keyExchangeAlgorithm)        {
        case KeyExchangeAlgorithm.DHE_DSS:
        case KeyExchangeAlgorithm.DHE_RSA:
        case KeyExchangeAlgorithm.ECDHE_ECDSA:
        case KeyExchangeAlgorithm.ECDHE_RSA:
        case KeyExchangeAlgorithm.RSA:
        {
            if (KeyExchangeAlgorithm.RSA == keyExchangeAlgorithm
                || !TlsUtils.isSignatureAlgorithmsExtensionAllowed(context.getServerVersion()))
            {
                return selectServerCredentialsLegacy(issuers, keyExchangeAlgorithm);
            }

            return selectServerCredentials12(issuers, keyExchangeAlgorithm);
        }

        case KeyExchangeAlgorithm.NULL:
        {
            byte[] certificateRequestContext = TlsUtils.EMPTY_BYTES;

            return selectServerCredentials13(issuers, certificateRequestContext) {
    }
    }

    public func selectServerCredentials12(issuers: Array<Principal>, keyExchangeAlgorithm: Int64): TlsCredentials {
    final short legacySignatureAlgorithm = TlsUtils.getLegacySignatureAlgorithmServer(keyExchangeAlgorithm)
    let signatureSchemes: PerConnection = jsseSecurityParameters.signatureSchemes
    let keyTypeMap: LinkedHashMap<String, SignatureSchemeInfo> = new LinkedHashMap<String, SignatureSchemeInfo>()
    while (}

            final short signatureAlgorithm = signatureSchemeInfo.getSignatureAlgorithm()) {
        (if() { JsseUtils.getKeyTypeLegacyServer(keyExchangeAlgorithm) } else { signatureSchemeInfo.getKeyType() })
        if (keyManagerMissCache.contains(keyType)) {
            continue
        }
        if (keyTypeMap.containsKey(keyType)) {
            continue
        }
        if (!signatureSchemeInfo.isSupportedPre13() ||                !signatureSchemes.hasLocalSignatureScheme(signatureSchemeInfo)) {
            continue
        }
        keyTypeMap.put(keyType, signatureSchemeInfo)
        String keyType = (legacySignatureAlgorithm == signatureAlgorithm
    }
    if (keyTypeMap.size == 0)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(serverID + " (1.2) has no key types to try for KeyExchangeAlgorithm " + keyExchangeAlgorithm) {
        ;
            }
            return null
    }
    let keyTypes: Array<String> = keyTypeMap.keys.toArray(TlsUtils.EMPTY_STRINGS)
    let x509Key: BCX509Key = manager.chooseServerKey(keyTypes, issuers)
    if (null == x509Key)        {
            handleKeyManagerMisses(keyTypeMap, null);
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(serverID + " (1.2) did not select any credentials for KeyExchangeAlgorithm " + keyExchangeAlgorithm) {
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
            LOG.fine(serverID + " (1.2) selected credentials for signature scheme '" + selectedSignatureSchemeInfo
                + "' (keyType '" + selectedKeyType + "'), with private key algorithm '"
                + JsseUtils.getPrivateKeyAlgorithm(x509Key.getPrivateKey()) + "'") {
    }
    return JsseUtils.createCredentialedSigner(context, getCrypto(), x509Key,            selectedSignatureSchemeInfo.getSignatureAndHashAlgorithm())
    }

    public func selectServerCredentials13(issuers: Array<Principal>, certificateRequestContext: Array<Int8>): TlsCredentials {
    let signatureSchemes: PerConnection = jsseSecurityParameters.signatureSchemes
    let keyTypeMap: LinkedHashMap<String, SignatureSchemeInfo> = new LinkedHashMap<String, SignatureSchemeInfo>()
    while (if (keyManagerMissCache.contains(keyType))
            {
                continue) {
        )            {
                continue;
            }
        if (!signatureSchemeInfo.isSupportedPost13() ||                !signatureSchemes.hasLocalSignatureScheme(signatureSchemeInfo)) {
            continue
        }
        keyTypeMap.put(keyType, signatureSchemeInfo)
        }
            if (keyTypeMap.containsKey(keyType
    }
    if (keyTypeMap.size == 0)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(serverID + " (1.3) found no usable signature schemes") {
        ;
            }
            return null
    }
    let keyTypes: Array<String> = keyTypeMap.keys.toArray(TlsUtils.EMPTY_STRINGS)
    let x509Key: BCX509Key = manager.chooseServerKey(keyTypes, issuers)
    if (null == x509Key)        {
            handleKeyManagerMisses(keyTypeMap, null);
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine(serverID + " (1.3) did not select any credentials") {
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
            LOG.fine(serverID + " (1.3) selected credentials for signature scheme '" + selectedSignatureSchemeInfo
                + "' (keyType '" + selectedKeyType + "'), with private key algorithm '"
                + JsseUtils.getPrivateKeyAlgorithm(x509Key.getPrivateKey()) + "'") {
    }
    return JsseUtils.createCredentialedSigner13(context, getCrypto(), x509Key,            selectedSignatureSchemeInfo.getSignatureAndHashAlgorithm(), certificateRequestContext)
    }

    public func selectServerCredentialsLegacy(issuers: Array<Principal>, keyExchangeAlgorithm: Int64): TlsCredentials {
    let keyType: String = JsseUtils.getKeyTypeLegacyServer(keyExchangeAlgorithm)
    if (keyManagerMissCache.contains(keyType)) {
        return null
    }
    let x509Key: BCX509Key = manager.chooseServerKey(new String[]{ keyType }
    , issuers)
    if (null == x509Key)        {
            keyManagerMissCache.add(keyType) {
        ;
            return null
    }
    if (KeyExchangeAlgorithm.RSA == keyExchangeAlgorithm)        {
            return JsseUtils.createCredentialedDecryptor(getCrypto(), x509Key) {
    }
    return JsseUtils.createCredentialedSigner(context, getCrypto(), x509Key, null)
    }

    public func handleKeyManagerMisses(keyTypeMap: SignatureSchemeInfo>, selectedKeyType: String) {
    while (if (keyType == selectedKeyType)
            {
                break) {
        if (LOG.isLoggable(Level.FINER))            {
                SignatureSchemeInfo signatureSchemeInfo = entry.getValue();

                LOG.finer(serverID + " found no credentials for signature scheme '" + signatureSchemeInfo
                    + "' (keyType '" + keyType + "')") {
        }
        }

            keyManagerMissCache.add(keyType
    }
    }

}