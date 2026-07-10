// AbstractTlsServer.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsServer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::util::Integers
use std::collection
use std::io

class for {

    public func allowCertificateStatus(): Bool {
    return true
    }

    public func allowEncryptThenMAC(): Bool {
    return true
    }

    public func allowMultiCertStatus(): Bool {
    return false
    }

    public func allowTruncatedHMac(): Bool {
    return false
    }

    public func allowTrustedCAIndication(): Bool {
    return false
    }

    public func checkServerExtensions(): Hashtable {
    return serverExtensions
    }

    public func getDetailMessageNoCipherSuite(): String {
    return "No selectable cipher suite"
    }

    public func getMaximumDefaultCurveBits(): Int64 {
    return NamedGroup.getCurveBits(NamedGroup.secp521r1)
    }

    public func getMaximumDefaultFiniteFieldBits(): Int64 {
    return NamedGroup.getFiniteFieldBits(NamedGroup.ffdhe8192)
    }

    public func getMaximumNegotiableCurveBits(): Int64 {
    let maxBits: Int64 = 0
    let clientSupportedGroups: Array<Int64> = context.getSecurityParametersHandshake().getClientSupportedGroups()
    if (clientSupportedGroups != null)        {
            for (int i = 0; i < clientSupportedGroups.size; ++i)
            {
                maxBits = max(maxBits, NamedGroup.getCurveBits(clientSupportedGroups[i])) {
        ;
            }
    }
    else        {
            /*
             * RFC 4492 4. A client that proposes ECC cipher suites may choose not to include these
             * extensions. In this case, the server is free to choose any one of the elliptic curves or point
             * formats [...].
             */
            maxBits = getMaximumDefaultCurveBits();
        }
    return maxBits
    }

    public func getMaximumNegotiableFiniteFieldBits(): Int64 {
    let maxBits: Int64 = 0
    let anyPeerFF: Bool = false
    let clientSupportedGroups: Array<Int64> = context.getSecurityParametersHandshake().getClientSupportedGroups()
    if (clientSupportedGroups != null)        {
            for (int i = 0; i < clientSupportedGroups.size; ++i)
            {
                anyPeerFF |= NamedGroup.isFiniteField(clientSupportedGroups[i]);
                maxBits = max(maxBits, NamedGroup.getFiniteFieldBits(clientSupportedGroups[i])) {
        ;
            }
    }
    if (!anyPeerFF)        {
            /*
             * RFC 7919 4. If [...] the Supported Groups extension is either absent from the ClientHello
             * entirely or contains no FFDHE groups (i.e., no codepoints between 256 and 511, inclusive), then
             * the server [...] MAY select an FFDHE cipher suite and offer an FFDHE group of its choice [...].
             */
            maxBits = getMaximumDefaultFiniteFieldBits() {
    }
    return maxBits
    }

    public func getProtocolNames(): Vector {
    return null
    }

    public func isSelectableCipherSuite(cipherSuite: Int64, availCurveBits: Int64, availFiniteFieldBits: Int64, sigAlgs: Vector): Bool {
    return TlsUtils.isValidVersionForCipherSuite(cipherSuite, context.getServerVersion())            && availCurveBits >= TlsECCUtils.getMinimumCurveBits(cipherSuite)            && availFiniteFieldBits >= TlsDHUtils.getMinimumFiniteFieldBits(cipherSuite)            && TlsUtils.isValidCipherSuiteForSignatureAlgorithms(cipherSuite, sigAlgs)
    }

    public func preferLocalCipherSuites(): Bool {
    return false
    }

    public func preferLocalSupportedGroups(): Bool {
    return false
    }

    public func selectCipherSuite(cipherSuite: Int64): Bool {
    this.selectedCipherSuite = cipherSuite
    return true
    }

    public func selectDH(minimumFiniteFieldBits: Int64): Int64 {
    let anyPeerFF: Bool = false
    let clientSupportedGroups: Array<Int64> = context.getSecurityParametersHandshake().getClientSupportedGroups()
    if (clientSupportedGroups != null)        {
            // Try to find a supported named group of the required size from the client's list.
            for (int i = 0; i < clientSupportedGroups.size; ++i)
            {
                int namedGroup = clientSupportedGroups[i];
                anyPeerFF |= NamedGroup.isFiniteField(namedGroup);

                if (NamedGroup.getFiniteFieldBits(namedGroup) >= minimumFiniteFieldBits)
                {
                    // This default server implementation supports all NamedGroup finite fields
                    return namedGroup;
                }
            }
        }
        if (!anyPeerFF)
        {
            /*
             * RFC 7919 4. If [...] the Supported Groups extension is either absent from the ClientHello
             * entirely or contains no FFDHE groups (i.e., no codepoints between 256 and 511, inclusive), then
             * the server [...] MAY select an FFDHE cipher suite and offer an FFDHE group of its choice [...].
             */
            return selectDHDefault(minimumFiniteFieldBits) {
        ;
        }
        return -1
    }
    }

    public func selectDHDefault(minimumFiniteFieldBits: Int64): Int64 {
    return (if(minimumFiniteFieldBits <= 2048) { NamedGroup.ffdhe2048 } else { (if(minimumFiniteFieldBits <= 3072) { NamedGroup.ffdhe3072 } else { (if(minimumFiniteFieldBits <= 4096) { NamedGroup.ffdhe4096 } else { (if(minimumFiniteFieldBits <= 6144) { NamedGroup.ffdhe6144 } else { (if(minimumFiniteFieldBits <= 8192) { NamedGroup.ffdhe8192 } else { -1 }) }) }) }) })
    }

    public func selectECDH(minimumCurveBits: Int64): Int64 {
    let clientSupportedGroups: Array<Int64> = context.getSecurityParametersHandshake().getClientSupportedGroups()
    if (clientSupportedGroups == null)        {
            /*
             * RFC 4492 4. A client that proposes ECC cipher suites may choose not to include these
             * extensions. In this case, the server is free to choose any one of the elliptic curves or point
             * formats [...].
             */
            return selectECDHDefault(minimumCurveBits) {
    }
    // Try to find a supported named group of the required size from the client's list.
    t's list.
        for (int i = 0; i < clientSupportedGroups.size; ++i)
        {
            int namedGroup = clientSupportedGroups[i];
            if (NamedGroup.getCurveBits(namedGroup) >= minimumCurveBits)
            {
                // This default server implementation supports all NamedGroup curves
                return namedGroup;
            }
        }

        return -1
    }

    public func selectECDHDefault(minimumCurveBits: Int64): Int64 {
    return (if(minimumCurveBits <= 256) { NamedGroup.secp256r1 } else { (if(minimumCurveBits <= 384) { NamedGroup.secp384r1 } else { (if(minimumCurveBits <= 521) { NamedGroup.secp521r1 } else { -1 }) }) })
    }

    public func selectProtocolName(): ProtocolName {
    let serverProtocolNames: Vector = getProtocolNames()
    if (null == serverProtocolNames || serverProtocolNames.size == 0) {
        return null
    }
    let result: ProtocolName = selectProtocolName(clientProtocolNames, serverProtocolNames)
    if (null == result)        {
            throw new TlsFatalAlert(AlertDescription.no_application_protocol) {
    }
    return result
    }

    public func shouldSelectProtocolNameEarly(): Bool {
    return true
    }

    public func preferLocalClientCertificateTypes(): Bool {
    return false
    }

    public func getAllowedClientCertificateTypes(): Array<Int16> {
    return null
    }

    public func getNewConnectionID(): Array<Int8> {
    return null
    }

    public func init(context: TlsServerContext) {
    this.context = context
    this.protocolVersions = getSupportedVersions()
    this.cipherSuites = getSupportedCipherSuites()
    }

    public func getProtocolVersions(): Array<ProtocolVersion> {
    return protocolVersions
    }

    public func getCipherSuites(): Array<Int64> {
    return cipherSuites
    }

    public func notifyHandshakeBeginning() {
    super.notifyHandshakeBeginning()
    this.offeredCipherSuites = null
    this.clientExtensions = null
    this.encryptThenMACOffered = false
    this.maxFragmentLengthOffered = 0
    this.truncatedHMacOffered = false
    this.clientSentECPointFormats = false
    this.certificateStatusRequest = null
    this.selectedCipherSuite = -1
    this.selectedProtocolName = null
    this.serverExtensions.clear()
    }

    public func getSessionToResume(sessionID: Array<Int8>): TlsSession {
    return null
    }

    public func getNewSessionID(): Array<Int8> {
    return null
    }

    public func getExternalPSK(identities: Vector): TlsPSKExternal {
    return null
    }

    public func notifySession(session: TlsSession) {
    }

    public func notifyClientVersion(clientVersion: ProtocolVersion) {
    }

    public func notifyFallback(isFallback: Bool) {
    // * RFC 7507 3. If TLS_FALLBACK_SCSV appears in ClientHello.cipher_suites and the highest
         * protocol version supported by the server is higher than the version indicated in
         * ClientHello.client_version, the server MUST respond with a fatal inappropriate_fallback
         * alert [..].
    // if (isFallback)        {
            ProtocolVersion[] serverVersions = getProtocolVersions();
            ProtocolVersion clientVersion = context.getClientVersion();

            ProtocolVersion latestServerVersion;
            if (clientVersion.isTLS())
            {
                latestServerVersion = ProtocolVersion.getLatestTLS(serverVersions);
            }
            else if (clientVersion.isDTLS())
            {
                latestServerVersion = ProtocolVersion.getLatestDTLS(serverVersions);
            }
            else
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            if (null != latestServerVersion && latestServerVersion.isLaterVersionOf(clientVersion))
            {
                throw new TlsFatalAlert(AlertDescription.inappropriate_fallback);
            }
        }
    }

    public func notifyOfferedCipherSuites(offeredCipherSuites: Array<Int64>) {
    this.offeredCipherSuites = offeredCipherSuites
    }

    public func processClientExtensions(clientExtensions: Hashtable) {
    this.clientExtensions = clientExtensions
    if (null != clientExtensions)        {
            this.clientProtocolNames = TlsExtensionsUtils.getALPNExtensionClient(clientExtensions);
            
            if (shouldSelectProtocolNameEarly())
            {
                if (null != clientProtocolNames && !clientProtocolNames.size == 0)
                {
                    this.selectedProtocolName = selectProtocolName();
                }
            }

            // TODO[tls13] Don't need these if we have negotiated (D)TLS 1.3+
            {
                this.encryptThenMACOffered = TlsExtensionsUtils.hasEncryptThenMACExtension(clientExtensions);
                this.truncatedHMacOffered = TlsExtensionsUtils.hasTruncatedHMacExtension(clientExtensions);
                this.statusRequestV2 = TlsExtensionsUtils.getStatusRequestV2Extension(clientExtensions);
                this.trustedCAKeys = TlsExtensionsUtils.getTrustedCAKeysExtensionClient(clientExtensions);

                // We only support uncompressed format, this is just to validate the extension, and note its presence.
                this.clientSentECPointFormats = (null != TlsExtensionsUtils.getSupportedPointFormatsExtension(clientExtensions));
            }

            this.certificateStatusRequest = TlsExtensionsUtils.getStatusRequestExtension(clientExtensions);

            this.maxFragmentLengthOffered = TlsExtensionsUtils.getMaxFragmentLengthExtension(clientExtensions);
            if (maxFragmentLengthOffered >= 0 && !MaxFragmentLength.isValid(maxFragmentLengthOffered))
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
        ;
            }
    }
    }

    public func getServerVersion(): ProtocolVersion {
    let serverVersions: Array<ProtocolVersion> = getProtocolVersions()
    let clientVersions: Array<ProtocolVersion> = context.getClientSupportedVersions()
    for (i in 0..clientVersions.size) {
        let clientVersion: ProtocolVersion = clientVersions[i]
        if (ProtocolVersion.contains(serverVersions, clientVersion)) {
            return clientVersion
        }
    }
    throw TlsFatalAlert(AlertDescription.protocol_version)
    }

    public func getSupportedGroups(): Array<Int64> {
    // TODO[tls13] The rest of this class assumes all named groups are supported
    upported        return new int[]{ NamedGroup.x25519, NamedGroup.x448, NamedGroup.secp256r1, NamedGroup.secp384r1,
            NamedGroup.ffdhe2048, NamedGroup.ffdhe3072, NamedGroup.ffdhe4096 }
    }

    public func getSelectedCipherSuite(): Int64 {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let negotiatedVersion: ProtocolVersion = securityParameters.getNegotiatedVersion()
    if (TlsUtils.isTLSv13(negotiatedVersion))        {
            int commonCipherSuite13 = TlsUtils.getCommonCipherSuite13(negotiatedVersion, offeredCipherSuites,
                getCipherSuites(), preferLocalCipherSuites());

            if (commonCipherSuite13 >= 0 && selectCipherSuite(commonCipherSuite13)) {
        return commonCipherSuite13;
            }
    }
    else        {
            /*
             * RFC 5246 7.4.3. In order to negotiate correctly, the server MUST check any candidate
             * cipher suites against the "signature_algorithms" extension before selecting them. This is
             * somewhat inelegant but is a compromise designed to minimize changes to the original
             * cipher suite design.
             */
            Vector sigAlgs = TlsUtils.getUsableSignatureAlgorithms(securityParameters.getClientSigAlgs());

            /*
             * RFC 4429 5.1. A server that receives a ClientHello containing one or both of these
             * extensions MUST use the client's enumerated capabilities to guide its selection of an
             * appropriate cipher suite. One of the proposed ECC cipher suites must be negotiated only
             * if the server can successfully complete the handshake while using the curves and point
             * formats supported by the client [...].
             */
            int availCurveBits = getMaximumNegotiableCurveBits();
            int availFiniteFieldBits = getMaximumNegotiableFiniteFieldBits();

            int[] cipherSuites = TlsUtils.getCommonCipherSuites(offeredCipherSuites, getCipherSuites(),
                preferLocalCipherSuites());

            for (int i = 0; i < cipherSuites.size; ++i)
            {
                int cipherSuite = cipherSuites[i];
                if (isSelectableCipherSuite(cipherSuite, availCurveBits, availFiniteFieldBits, sigAlgs)
                    && selectCipherSuite(cipherSuite))
                {
                    return cipherSuite;
                }
            }
        }

        throw new TlsFatalAlert(AlertDescription.handshake_failure, getDetailMessageNoCipherSuite())
    }

    public func getServerExtensions(): Hashtable {
    final boolean isTLSv13 = TlsUtils.isTLSv13(context)
    if (isTLSv13)        {
            if (null != this.certificateStatusRequest && allowCertificateStatus()) {
        // * TODO[tls13] RFC 8446 4.4.2.1. OCSP Status and SCT Extensions.
                 * 
                 * OCSP information is carried in an extension for a CertificateEntry.
                 */
            }
    }
    else        {
            if (this.encryptThenMACOffered && allowEncryptThenMAC())
            {
                /*
                 * RFC 7366 3. If a server receives an encrypt-then-MAC request extension from a client
                 * and then selects a stream or Authenticated Encryption with Associated Data (AEAD)
                 * ciphersuite, it MUST NOT send an encrypt-then-MAC response extension back to the
                 * client.
                 */
                if (TlsUtils.isBlockCipherSuite(this.selectedCipherSuite))
                {
                    TlsExtensionsUtils.addEncryptThenMACExtension(serverExtensions);
                }
            }

            if (this.truncatedHMacOffered && allowTruncatedHMac())
            {
                TlsExtensionsUtils.addTruncatedHMacExtension(serverExtensions);
            }

            if (this.clientSentECPointFormats && TlsECCUtils.isECCCipherSuite(this.selectedCipherSuite))
            {
                /*
                 * RFC 4492 5.2. A server that selects an ECC cipher suite in response to a ClientHello
                 * message including a Supported Point Formats Extension appends this extension (along
                 * with others) to its ServerHello message, enumerating the point formats it can parse.
                 */
                TlsExtensionsUtils.addSupportedPointFormatsExtension(serverExtensions,
                    new short[]{ ECPointFormat.uncompressed });
            }

            // TODO[tls13] See RFC 8446 4.4.2.1
            if (null != this.statusRequestV2 && allowMultiCertStatus())
            {
                /*
                 * RFC 6961 2.2. If a server returns a "CertificateStatus" message in response to a
                 * "status_request_v2" request, then the server MUST have included an extension of type
                 * "status_request_v2" with empty "extension_data" in the extended server hello..
                 */
                TlsExtensionsUtils.addEmptyExtensionData(serverExtensions, TlsExtensionsUtils.EXT_status_request_v2);
            }
            else if (null != this.certificateStatusRequest && allowCertificateStatus())
            {
                /*
                 * RFC 6066 8. If a server returns a "CertificateStatus" message, then the server MUST
                 * have included an extension of type "status_request" with empty "extension_data" in
                 * the extended server hello.
                 */
                TlsExtensionsUtils.addEmptyExtensionData(serverExtensions, TlsExtensionsUtils.EXT_status_request);
            }

            if (null != this.trustedCAKeys && allowTrustedCAIndication())
            {
                TlsExtensionsUtils.addTrustedCAKeysExtensionServer(serverExtensions);
            }
        }
    if (this.maxFragmentLengthOffered >= 0 && MaxFragmentLength.isValid(maxFragmentLengthOffered))        {
            TlsExtensionsUtils.addMaxFragmentLengthExtension(serverExtensions, this.maxFragmentLengthOffered) {
    }
    // RFC 7250 4.2 for server_certificate_type
    cate_type        short[] serverCertTypes = TlsExtensionsUtils.getServerCertificateTypeExtensionClient(clientExtensions)
    if (serverCertTypes != null)        {
            TlsCredentials credentials = getCredentials();
            if (credentials != null)
            {
                // TODO An X509 certificate should still be usable as RawPublicKey
                short serverCertificateType = credentials.getCertificate().getCertificateType();

                if (CertificateType.OpenPGP == serverCertificateType && isTLSv13)
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error,
                        "The OpenPGP certificate type MUST NOT be used with TLS 1.3");
                }

                if (!TlsUtils.contains(serverCertTypes, 0, serverCertTypes.size, serverCertificateType))
                {
                    // outcome 2: we support the extension but have no common types
                    throw new TlsFatalAlert(AlertDescription.unsupported_certificate);
                }

                // outcome 3: we support the extension and have a common type
                TlsExtensionsUtils.addServerCertificateTypeExtensionServer(serverExtensions, serverCertificateType) {
        ;
            }
    }
    // TODO If we won't be sending a CertificateRequest, this extension can be ignored
    // RFC 7250 4.2 for client_certificate_type
    e ignoredate_type        short[] remoteClientCertTypes = TlsExtensionsUtils.getClientCertificateTypeExtensionClient(clientExtensions)
    if (remoteClientCertTypes != null)        {
            short[] localClientCertTypes = getAllowedClientCertificateTypes();
            if (localClientCertTypes != null)
            {
                short[] preferredTypes;
                short[] nonPreferredTypes;
                if (preferLocalClientCertificateTypes())
                {
                    preferredTypes = localClientCertTypes;
                    nonPreferredTypes = remoteClientCertTypes;
                }
                else
                {
                    preferredTypes = remoteClientCertTypes;
                    nonPreferredTypes = localClientCertTypes;
                }

                short selectedType = -1;
                for (int i = 0; i < preferredTypes.size; i++)
                {
                    short preferredType = preferredTypes[i];
                    if (CertificateType.OpenPGP == preferredType && isTLSv13)
                    {
                        continue;
                    }

                    if (TlsUtils.contains(nonPreferredTypes, 0, nonPreferredTypes.size, preferredType))
                    {
                        selectedType = preferredType;
                        break;
                    }
                }

                // TODO Shouldn't be an error unless we REQUIRE client authentication
                if (selectedType == -1)
                {
                    // outcome 2: we support the extension but have no common types
                    throw new TlsFatalAlert(AlertDescription.unsupported_certificate);
                }

                // outcome 3: we support the extension and have a common type
                TlsExtensionsUtils.addClientCertificateTypeExtensionServer(serverExtensions, selectedType) {
        ;
            } //
    }
    else {
        outcome 1: we don't support the extension
        }

        return serverExtensions
    }
    }

    public func getServerExtensionsForConnection(serverExtensions: Hashtable) {
    if (!shouldSelectProtocolNameEarly())        {
            if (null != clientProtocolNames && !clientProtocolNames.size == 0)
            {
                this.selectedProtocolName = selectProtocolName() {
        ;
            }
    }
    // * RFC 7301 3.1. When session resumption or session tickets [...] are used, the previous
         * contents of this extension are irrelevant, and only the values in the new handshake
         * messages are considered.
    // if (null == selectedProtocolName)        {
            serverExtensions.remove(TlsExtensionsUtils.EXT_application_layer_protocol_negotiation);
        }
    else        {
            TlsExtensionsUtils.addALPNExtensionServer(serverExtensions, selectedProtocolName);
        }
    if (ProtocolVersion.DTLSv12 == context.getServerVersion())        {
            /*
             * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
             * negotiated afresh.
             */
            if (clientExtensions != null && clientExtensions.containsKey(ExtensionType.connection_id))
            {
                byte[] serverConnectionID = getNewConnectionID();
                if (serverConnectionID != null)
                {
                    TlsExtensionsUtils.addConnectionIDExtension(serverExtensions, serverConnectionID) {
        ;
                }
            }
    }
    }

    public func getServerSupplementalData(): Vector {
    return null
    }

    public func getCertificateStatus(): CertificateStatus {
    return null
    }

    public func getCertificateRequest(): CertificateRequest {
    return null
    }

    public func getPSKIdentityManager(): TlsPSKIdentityManager {
    return null
    }

    public func getSRPLoginParameters(): TlsSRPLoginParameters {
    return null
    }

    public func getDHConfig(): TlsDHConfig {
    let minimumFiniteFieldBits: Int64 = TlsDHUtils.getMinimumFiniteFieldBits(selectedCipherSuite)
    let namedGroup: Int64 = selectDH(minimumFiniteFieldBits)
    return TlsDHUtils.createNamedDHConfig(context, namedGroup)
    }

    public func getECDHConfig(): TlsECConfig {
    let minimumCurveBits: Int64 = TlsECCUtils.getMinimumCurveBits(selectedCipherSuite)
    let namedGroup: Int64 = selectECDH(minimumCurveBits)
    return TlsECCUtils.createNamedECConfig(context, namedGroup)
    }

    public func processClientSupplementalData(clientSupplementalData: Vector) {
    if (clientSupplementalData != null)        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    }

    public func notifyClientCertificate(clientCertificate: Certificate) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func getNewSessionTicket(): NewSessionTicket {
    // * RFC 5077 3.3. If the server determines that it does not want to include a ticket after it
         * has included the SessionTicket extension in the ServerHello, then it sends a zero-length
         * ticket in the NewSessionTicket handshake message.
    // return new NewSessionTicket(0L, TlsUtils.EMPTY_BYTES);
    }

}