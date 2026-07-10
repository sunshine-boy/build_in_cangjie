// AbstractTlsClient.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsClient
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::util::Integers
use std::collection
use std::io

class for {

    public func allowUnexpectedServerExtension(extensionType: Int64, extensionData: Array<Int8>): Bool {
    match (extensionType.intValue())        {
        case ExtensionType.supported_groups:
            /*
             * Exception added based on field reports that some servers do send this, although the
             * Supported Elliptic Curves Extension is clearly intended to be client-only. If
             * present, we still require that it is a valid EllipticCurveList.
             */
            TlsExtensionsUtils.readSupportedGroupsExtension(extensionData);
            return true;

        case ExtensionType.ec_point_formats:
            /*
             * Exception added based on field reports that some servers send this even when they
             * didn't negotiate an ECC cipher suite. If present, we still require that it is a valid
             * ECPointFormatList.
             */
            TlsExtensionsUtils.readSupportedPointFormatsExtension(extensionData) {
    }
    }

    public func getNamedGroupRoles(): Vector {
    let namedGroupRoles: Vector = TlsUtils.getNamedGroupRoles(getCipherSuites())
    let sigAlgs: Vector = supportedSignatureAlgorithms, sigAlgsCert = supportedSignatureAlgorithmsCert
    if ((null == sigAlgs || TlsUtils.containsAnySignatureAlgorithm(sigAlgs, SignatureAlgorithm.ecdsa))            || (null != sigAlgsCert && TlsUtils.containsAnySignatureAlgorithm(sigAlgsCert, SignatureAlgorithm.ecdsa)))        {
            TlsUtils.addToSet(namedGroupRoles, NamedGroupRole.ecdsa) {
    }
    return namedGroupRoles
    }

    public func checkForUnexpectedServerExtension(serverExtensions: Hashtable, extensionType: Int64) {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(serverExtensions, extensionType)
    if (extensionData != null && !allowUnexpectedServerExtension(extensionType, extensionData))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    }

    public func getNewConnectionID(): Array<Int8> {
    return null
    }

    public func getPSKIdentity(): TlsPSKIdentity {
    return null
    }

    public func getSRPIdentity(): TlsSRPIdentity {
    return null
    }

    public func getDHGroupVerifier(): TlsDHGroupVerifier {
    return DefaultTlsDHGroupVerifier()
    }

    public func getSRPConfigVerifier(): TlsSRPConfigVerifier {
    return DefaultTlsSRPConfigVerifier()
    }

    public func getCertificateAuthorities(): Vector {
    return null
    }

    public func getProtocolNames(): Vector {
    return null
    }

    public func getCertificateStatusRequest(): CertificateStatusRequest {
    return new CertificateStatusRequest(CertificateStatusType.ocsp, new OCSPStatusRequest(null, null))
    }

    public func getMultiCertStatusRequest(): Vector {
    return null
    }

    public func getSNIServerNames(): Vector {
    return null
    }

    public func getSupportedGroups(namedGroupRoles: Vector): Vector {
    let crypto: TlsCrypto = getCrypto()
    let supportedGroups: Vector = Vector()
    if (namedGroupRoles.contains(NamedGroupRole.ecdh))        {
            TlsUtils.addIfSupported(supportedGroups, crypto,
                new int[]{ NamedGroup.x25519, NamedGroup.x448 }) {
    }
    if (namedGroupRoles.contains(NamedGroupRole.ecdh) ||            namedGroupRoles.contains(NamedGroupRole.ecdsa))        {
            TlsUtils.addIfSupported(supportedGroups, crypto,
                new int[]{ NamedGroup.secp256r1, NamedGroup.secp384r1 }) {
    }
    if (namedGroupRoles.contains(NamedGroupRole.dh))        {
            TlsUtils.addIfSupported(supportedGroups, crypto,
                new int[]{ NamedGroup.ffdhe2048, NamedGroup.ffdhe3072, NamedGroup.ffdhe4096 }) {
    }
    return supportedGroups
    }

    public func getSupportedSignatureAlgorithms(): Vector {
    return TlsUtils.getDefaultSupportedSignatureAlgorithms(context)
    }

    public func getSupportedSignatureAlgorithmsCert(): Vector {
    return null
    }

    public func getTrustedCAIndication(): Vector {
    return null
    }

    public func getAllowedClientCertificateTypes(): Array<Int16> {
    return null
    }

    public func getAllowedServerCertificateTypes(): Array<Int16> {
    return null
    }

    public func init(context: TlsClientContext) {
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
    this.supportedGroups = null
    this.supportedSignatureAlgorithms = null
    this.supportedSignatureAlgorithmsCert = null
    }

    public func getSessionToResume(): TlsSession {
    return null
    }

    public func getExternalPSKs(): Vector {
    return null
    }

    public func isFallback(): Bool {
    // * RFC 7507 4. The TLS_FALLBACK_SCSV cipher suite value is meant for use by clients that
         * repeat a connection attempt with a downgraded protocol (perform a "fallback retry") in
         * order to work around interoperability problems with legacy servers.
    // return false;
    }

    public func getClientExtensions(): Hashtable {
    let clientExtensions: Hashtable = Hashtable()
    let offeringTLSv13Plus: Bool = false
    let offeringPreTLSv13: Bool = false
    let offeringDTLSv12: Bool = false
    {
            ProtocolVersion[] supportedVersions = getProtocolVersions();
            for (int i = 0; i < supportedVersions.size; ++i)
            {
                ProtocolVersion supportedVersion = supportedVersions[i];
                if (TlsUtils.isTLSv13(supportedVersion))
                {
                    offeringTLSv13Plus = true;
                }
                else
                {
                    offeringPreTLSv13 = true;
                }

                offeringDTLSv12 |= ProtocolVersion.DTLSv12 == supportedVersion;
            }
        }
    let protocolNames: Vector = getProtocolNames()
    if (protocolNames != null)        {
            TlsExtensionsUtils.addALPNExtensionClient(clientExtensions, protocolNames) {
    }
    let sniServerNames: Vector = getSNIServerNames()
    if (sniServerNames != null)        {
            TlsExtensionsUtils.addServerNameExtensionClient(clientExtensions, sniServerNames) {
    }
    let statusRequest: CertificateStatusRequest = getCertificateStatusRequest()
    if (statusRequest != null)        {
            TlsExtensionsUtils.addStatusRequestExtension(clientExtensions, statusRequest) {
    }
    if (offeringTLSv13Plus)        {
            Vector certificateAuthorities = getCertificateAuthorities();
            if (certificateAuthorities != null)
            {
                TlsExtensionsUtils.addCertificateAuthoritiesExtension(clientExtensions, certificateAuthorities) {
        ;
            }
    }
    if (offeringPreTLSv13)        {
            // TODO Shouldn't add if no offered cipher suite uses a block cipher?
            TlsExtensionsUtils.addEncryptThenMACExtension(clientExtensions);

            Vector statusRequestV2 = getMultiCertStatusRequest();
            if (statusRequestV2 != null)
            {
                TlsExtensionsUtils.addStatusRequestV2Extension(clientExtensions, statusRequestV2);
            }

            Vector trustedCAKeys = getTrustedCAIndication();
            if (trustedCAKeys != null)
            {
                TlsExtensionsUtils.addTrustedCAKeysExtensionClient(clientExtensions, trustedCAKeys);
            }
        }

        ProtocolVersion clientVersion = context.getClientVersion();

        /*
         * RFC 5246 7.4.1.4.1. Note: this extension is not meaningful for TLS versions prior to 1.2.
         * Clients MUST NOT offer it if they are offering prior versions.
         */
        if (TlsUtils.isSignatureAlgorithmsExtensionAllowed(clientVersion))
        {
            Vector supportedSigAlgs = getSupportedSignatureAlgorithms();
            if (null != supportedSigAlgs && !supportedSigAlgs.size == 0)
            {
                this.supportedSignatureAlgorithms = supportedSigAlgs;

                TlsExtensionsUtils.addSignatureAlgorithmsExtension(clientExtensions, supportedSigAlgs);
            }

            Vector supportedSigAlgsCert = getSupportedSignatureAlgorithmsCert();
            if (null != supportedSigAlgsCert && !supportedSigAlgsCert.size == 0)
            {
                this.supportedSignatureAlgorithmsCert = supportedSigAlgsCert;

                TlsExtensionsUtils.addSignatureAlgorithmsCertExtension(clientExtensions, supportedSigAlgsCert);
            }
        }

        Vector namedGroupRoles = getNamedGroupRoles();

        Vector supportedGroups = getSupportedGroups(namedGroupRoles);
        if (supportedGroups != null && !supportedGroups.size == 0)
        {
            this.supportedGroups = supportedGroups;

            TlsExtensionsUtils.addSupportedGroupsExtension(clientExtensions, supportedGroups);
        }

        if (offeringPreTLSv13)
        {
            if (namedGroupRoles.contains(NamedGroupRole.ecdh)
                || namedGroupRoles.contains(NamedGroupRole.ecdsa))
            {
                TlsExtensionsUtils.addSupportedPointFormatsExtension(clientExtensions, new short[]{ ECPointFormat.uncompressed });
            }
        }

        {
            /*
             * RFC 7250 4.1. If the client has no remaining certificate types to send in the client hello, other than
             * the default X.509 type, it MUST omit the client_certificate_type extension [..].
             */
            short[] clientCertTypes = getAllowedClientCertificateTypes();
            if (clientCertTypes != null &&
                TlsUtils.containsNot(clientCertTypes, 0, clientCertTypes.size, CertificateType.X509))
            {
                TlsExtensionsUtils.addClientCertificateTypeExtensionClient(clientExtensions, clientCertTypes);
            }
        }

        {
            /*
             * RFC 7250 4.1. If the client has no remaining certificate types to send in the client hello, other than
             * the default X.509 certificate type, it MUST omit the entire server_certificate_type extension [..].
             */
            short[] serverCertTypes = getAllowedServerCertificateTypes();
            if (serverCertTypes != null &&
                TlsUtils.containsNot(serverCertTypes, 0, serverCertTypes.size, CertificateType.X509))
            {
                TlsExtensionsUtils.addServerCertificateTypeExtensionClient(clientExtensions, serverCertTypes);
            }
        }

        if (offeringDTLSv12)
        {
            /*
             * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
             * negotiated afresh.
             */
            byte[] clientConnectionID = getNewConnectionID();
            if (clientConnectionID != null)
            {
                TlsExtensionsUtils.addConnectionIDExtension(clientExtensions, clientConnectionID) {
        ;
            }
        }

        return clientExtensions
    }
    }

    public func getEarlyKeyShareGroups(): Vector {
    // * RFC 8446 4.2.8. Each KeyShareEntry value MUST correspond to a group offered in the
         * "supported_groups" extension and MUST appear in the same order. However, the values MAY
         * be a non-contiguous subset of the "supported_groups" extension and MAY omit the most
         * preferred groups.
    // if (null == supportedGroups || supportedGroups.isEmpty())        {
            return null;
        }
    if (supportedGroups.contains(NamedGroup.x25519))        {
            return TlsUtils.vectorOfOne(NamedGroup.x25519) {
    }
    if (supportedGroups.contains(NamedGroup.secp256r1))        {
            return TlsUtils.vectorOfOne(NamedGroup.secp256r1) {
    }
    return TlsUtils.vectorOfOne(supportedGroups.elementAt(0))
    }

    public func shouldUseCompatibilityMode(): Bool {
    return true
    }

    public func notifyServerVersion(serverVersion: ProtocolVersion) {
    }

    public func notifySessionToResume(session: TlsSession) {
    }

    public func notifySessionID(sessionID: Array<Int8>) {
    }

    public func notifySelectedCipherSuite(selectedCipherSuite: Int64) {
    }

    public func notifySelectedPSK(selectedPSK: TlsPSK) {
    }

    public func processServerExtensions(serverExtensions: Hashtable) {
    if (null == serverExtensions) {
        return
    }
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let isTLSv13: Bool = TlsUtils.isTLSv13(securityParameters.getNegotiatedVersion())
    if (isTLSv13) {
        // * NOTE: From TLS 1.3 the protocol classes are strict about what extensions can appear.
    }
    else        {
            /*
             * RFC 5246 7.4.1.4.1. Servers MUST NOT send this extension.
             */
            checkForUnexpectedServerExtension(serverExtensions, TlsExtensionsUtils.EXT_signature_algorithms);
            checkForUnexpectedServerExtension(serverExtensions, TlsExtensionsUtils.EXT_signature_algorithms_cert);

            checkForUnexpectedServerExtension(serverExtensions, TlsExtensionsUtils.EXT_supported_groups);

            int selectedCipherSuite = securityParameters.getCipherSuite();

            if (TlsECCUtils.isECCCipherSuite(selectedCipherSuite))
            {
                // We only support uncompressed format, this is just to validate the extension, if present.
                TlsExtensionsUtils.getSupportedPointFormatsExtension(serverExtensions);
            }
            else
            {
                checkForUnexpectedServerExtension(serverExtensions, TlsExtensionsUtils.EXT_ec_point_formats);
            }

            /*
             * RFC 7685 3. The server MUST NOT echo the extension.
             */
            checkForUnexpectedServerExtension(serverExtensions, TlsExtensionsUtils.EXT_padding);
        }
    }

    public func processServerSupplementalData(serverSupplementalData: Vector) {
    if (serverSupplementalData != null)        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    }

    public func getClientSupplementalData(): Vector {
    return null
    }

    public func notifyNewSessionTicket(newSessionTicket: NewSessionTicket) {
    }

}