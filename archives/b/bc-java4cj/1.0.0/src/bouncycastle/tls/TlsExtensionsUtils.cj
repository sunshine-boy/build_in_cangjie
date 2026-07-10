// TlsExtensionsUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsExtensionsUtils
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::io

class TlsExtensionsUtils {

    static public func ensureExtensionsInitialised(extensions: Hashtable): Hashtable {
    return (if(extensions == null) { Hashtable() } else { extensions })
    }

    static public func addALPNExtensionClient(extensions: Hashtable, protocolNameList: Vector) {
    extensions.put(EXT_application_layer_protocol_negotiation, createALPNExtensionClient(protocolNameList))
    }

    static public func addALPNExtensionServer(extensions: Hashtable, protocolName: ProtocolName) {
    extensions.put(EXT_application_layer_protocol_negotiation, createALPNExtensionServer(protocolName))
    }

    static public func addCertificateAuthoritiesExtension(extensions: Hashtable, authorities: Vector) {
    extensions.put(EXT_certificate_authorities, createCertificateAuthoritiesExtension(authorities))
    }

    static public func addClientCertificateTypeExtensionClient(extensions: Hashtable, certificateTypes: Array<Int16>) {
    extensions.put(EXT_client_certificate_type, createCertificateTypeExtensionClient(certificateTypes))
    }

    static public func addClientCertificateTypeExtensionServer(extensions: Hashtable, certificateType: Int16) {
    extensions.put(EXT_client_certificate_type, createCertificateTypeExtensionServer(certificateType))
    }

    static public func addClientCertificateURLExtension(extensions: Hashtable) {
    extensions.put(EXT_client_certificate_url, createClientCertificateURLExtension())
    }

    static public func addCompressCertificateExtension(extensions: Hashtable, algorithms: Array<Int64>) {
    extensions.put(EXT_compress_certificate, createCompressCertificateExtension(algorithms))
    }

    static public func addConnectionIDExtension(extensions: Hashtable, connectionID: Array<Int8>) {
    extensions.put(EXT_connection_id, createConnectionIDExtension(connectionID))
    }

    static public func addCookieExtension(extensions: Hashtable, cookie: Array<Int8>) {
    extensions.put(EXT_cookie, createCookieExtension(cookie))
    }

    static public func addEarlyDataIndication(extensions: Hashtable) {
    extensions.put(EXT_early_data, createEarlyDataIndication())
    }

    static public func addEarlyDataMaxSize(extensions: Hashtable, maxSize: Int64) {
    extensions.put(EXT_early_data, createEarlyDataMaxSize(maxSize))
    }

    static public func addEmptyExtensionData(extensions: Hashtable, extType: Int64) {
    extensions.put(extType, createEmptyExtensionData())
    }

    static public func addEncryptThenMACExtension(extensions: Hashtable) {
    extensions.put(EXT_encrypt_then_mac, createEncryptThenMACExtension())
    }

    static public func addExtendedMasterSecretExtension(extensions: Hashtable) {
    extensions.put(EXT_extended_master_secret, createExtendedMasterSecretExtension())
    }

    static public func addHeartbeatExtension(extensions: Hashtable, heartbeatExtension: HeartbeatExtension) {
    extensions.put(EXT_heartbeat, createHeartbeatExtension(heartbeatExtension))
    }

    static public func addKeyShareClientHello(extensions: Hashtable, clientShares: Vector) {
    extensions.put(EXT_key_share, createKeyShareClientHello(clientShares))
    }

    static public func addKeyShareHelloRetryRequest(extensions: Hashtable, namedGroup: Int64) {
    extensions.put(EXT_key_share, createKeyShareHelloRetryRequest(namedGroup))
    }

    static public func addKeyShareServerHello(extensions: Hashtable, serverShare: KeyShareEntry) {
    extensions.put(EXT_key_share, createKeyShareServerHello(serverShare))
    }

    static public func addMaxFragmentLengthExtension(extensions: Hashtable, maxFragmentLength: Int16) {
    extensions.put(EXT_max_fragment_length, createMaxFragmentLengthExtension(maxFragmentLength))
    }

    static public func addOIDFiltersExtension(extensions: Hashtable, filters: Hashtable) {
    extensions.put(EXT_oid_filters, createOIDFiltersExtension(filters))
    }

    static public func addPaddingExtension(extensions: Hashtable, dataLength: Int64) {
    extensions.put(EXT_padding, createPaddingExtension(dataLength))
    }

    static public func addPostHandshakeAuthExtension(extensions: Hashtable) {
    extensions.put(EXT_post_handshake_auth, createPostHandshakeAuthExtension())
    }

    static public func addPreSharedKeyClientHello(extensions: Hashtable, offeredPsks: OfferedPsks) {
    extensions.put(EXT_pre_shared_key, createPreSharedKeyClientHello(offeredPsks))
    }

    static public func addPreSharedKeyServerHello(extensions: Hashtable, selectedIdentity: Int64) {
    extensions.put(EXT_pre_shared_key, createPreSharedKeyServerHello(selectedIdentity))
    }

    static public func addPSKKeyExchangeModesExtension(extensions: Hashtable, modes: Array<Int16>) {
    extensions.put(EXT_psk_key_exchange_modes, createPSKKeyExchangeModesExtension(modes))
    }

    static public func addRecordSizeLimitExtension(extensions: Hashtable, recordSizeLimit: Int64) {
    extensions.put(EXT_record_size_limit, createRecordSizeLimitExtension(recordSizeLimit))
    }

    static public func addServerCertificateTypeExtensionClient(extensions: Hashtable, certificateTypes: Array<Int16>) {
    extensions.put(EXT_server_certificate_type, createCertificateTypeExtensionClient(certificateTypes))
    }

    static public func addServerCertificateTypeExtensionServer(extensions: Hashtable, certificateType: Int16) {
    extensions.put(EXT_server_certificate_type, createCertificateTypeExtensionServer(certificateType))
    }

    static public func addServerNameExtensionClient(extensions: Hashtable, serverNameList: Vector) {
    extensions.put(EXT_server_name, createServerNameExtensionClient(serverNameList))
    }

    static public func addServerNameExtensionServer(extensions: Hashtable) {
    extensions.put(EXT_server_name, createServerNameExtensionServer())
    }

    static public func addSignatureAlgorithmsExtension(extensions: Hashtable, supportedSignatureAlgorithms: Vector) {
    extensions.put(EXT_signature_algorithms, createSignatureAlgorithmsExtension(supportedSignatureAlgorithms))
    }

    static public func addSignatureAlgorithmsCertExtension(extensions: Hashtable, supportedSignatureAlgorithms: Vector) {
    extensions.put(EXT_signature_algorithms_cert, createSignatureAlgorithmsCertExtension(supportedSignatureAlgorithms))
    }

    static public func addStatusRequestExtension(extensions: Hashtable, statusRequest: CertificateStatusRequest) {
    extensions.put(EXT_status_request, createStatusRequestExtension(statusRequest))
    }

    static public func addStatusRequestV2Extension(extensions: Hashtable, statusRequestV2: Vector) {
    extensions.put(EXT_status_request_v2, createStatusRequestV2Extension(statusRequestV2))
    }

    static public func addSupportedGroupsExtension(extensions: Hashtable, namedGroups: Vector) {
    extensions.put(EXT_supported_groups, createSupportedGroupsExtension(namedGroups))
    }

    static public func addSupportedPointFormatsExtension(extensions: Hashtable, ecPointFormats: Array<Int16>) {
    extensions.put(EXT_ec_point_formats, createSupportedPointFormatsExtension(ecPointFormats))
    }

    static public func addSupportedVersionsExtensionClient(extensions: Hashtable, versions: Array<ProtocolVersion>) {
    extensions.put(EXT_supported_versions, createSupportedVersionsExtensionClient(versions))
    }

    static public func addSupportedVersionsExtensionServer(extensions: Hashtable, selectedVersion: ProtocolVersion) {
    extensions.put(EXT_supported_versions, createSupportedVersionsExtensionServer(selectedVersion))
    }

    static public func addTruncatedHMacExtension(extensions: Hashtable) {
    extensions.put(EXT_truncated_hmac, createTruncatedHMacExtension())
    }

    static public func addTrustedCAKeysExtensionClient(extensions: Hashtable, trustedAuthoritiesList: Vector) {
    extensions.put(EXT_trusted_ca_keys, createTrustedCAKeysExtensionClient(trustedAuthoritiesList))
    }

    static public func addTrustedCAKeysExtensionServer(extensions: Hashtable) {
    extensions.put(EXT_trusted_ca_keys, createTrustedCAKeysExtensionServer())
    }

    static public func getALPNExtensionClient(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_application_layer_protocol_negotiation)
    return (if(extensionData == null) { null } else { readALPNExtensionClient(extensionData) })
    }

    static public func getALPNExtensionServer(extensions: Hashtable): ProtocolName {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_application_layer_protocol_negotiation)
    return (if(extensionData == null) { null } else { readALPNExtensionServer(extensionData) })
    }

    static public func getCertificateAuthoritiesExtension(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_certificate_authorities)
    return (if(extensionData == null) { null } else { readCertificateAuthoritiesExtension(extensionData) })
    }

    static public func getClientCertificateTypeExtensionClient(extensions: Hashtable): Array<Int16> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_client_certificate_type)
    return (if(extensionData == null) { null } else { readCertificateTypeExtensionClient(extensionData) })
    }

    static public func getClientCertificateTypeExtensionServer(extensions: Hashtable): Int16 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_client_certificate_type)
    return (if(extensionData == null) { -1 } else { readCertificateTypeExtensionServer(extensionData) })
    }

    static public func getCompressCertificateExtension(extensions: Hashtable): Array<Int64> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_compress_certificate)
    return (if(extensionData == null) { null } else { readCompressCertificateExtension(extensionData) })
    }

    static public func getConnectionIDExtension(extensions: Hashtable): Array<Int8> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_connection_id)
    return (if(extensionData == null) { null } else { readConnectionIDExtension(extensionData) })
    }

    static public func getCookieExtension(extensions: Hashtable): Array<Int8> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_cookie)
    return (if(extensionData == null) { null } else { readCookieExtension(extensionData) })
    }

    static public func getEarlyDataMaxSize(extensions: Hashtable): Int64 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_early_data)
    return (if(extensionData == null) { -1L } else { readEarlyDataMaxSize(extensionData) })
    }

    static public func getHeartbeatExtension(extensions: Hashtable): HeartbeatExtension {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_heartbeat)
    return (if(extensionData == null) { null } else { readHeartbeatExtension(extensionData) })
    }

    static public func getKeyShareClientHello(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_key_share)
    return (if(extensionData == null) { null } else { readKeyShareClientHello(extensionData) })
    }

    static public func getKeyShareHelloRetryRequest(extensions: Hashtable): Int64 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_key_share)
    return (if(extensionData == null) { -1 } else { readKeyShareHelloRetryRequest(extensionData) })
    }

    static public func getKeyShareServerHello(extensions: Hashtable): KeyShareEntry {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_key_share)
    return (if(extensionData == null) { null } else { readKeyShareServerHello(extensionData) })
    }

    static public func getMaxFragmentLengthExtension(extensions: Hashtable): Int16 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_max_fragment_length)
    return (if(extensionData == null) { -1 } else { readMaxFragmentLengthExtension(extensionData) })
    }

    static public func getOIDFiltersExtension(extensions: Hashtable): Hashtable {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_oid_filters)
    return (if(extensionData == null) { null } else { readOIDFiltersExtension(extensionData) })
    }

    static public func getPaddingExtension(extensions: Hashtable): Int64 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_padding)
    return (if(extensionData == null) { -1 } else { readPaddingExtension(extensionData) })
    }

    static public func getPreSharedKeyClientHello(extensions: Hashtable): OfferedPsks {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_pre_shared_key)
    return (if(extensionData == null) { null } else { readPreSharedKeyClientHello(extensionData) })
    }

    static public func getPreSharedKeyServerHello(extensions: Hashtable): Int64 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_pre_shared_key)
    return (if(extensionData == null) { -1 } else { readPreSharedKeyServerHello(extensionData) })
    }

    static public func getPSKKeyExchangeModesExtension(extensions: Hashtable): Array<Int16> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_psk_key_exchange_modes)
    return (if(extensionData == null) { null } else { readPSKKeyExchangeModesExtension(extensionData) })
    }

    static public func getRecordSizeLimitExtension(extensions: Hashtable): Int64 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_record_size_limit)
    return (if(extensionData == null) { -1 } else { readRecordSizeLimitExtension(extensionData) })
    }

    static public func getServerCertificateTypeExtensionClient(extensions: Hashtable): Array<Int16> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_server_certificate_type)
    return (if(extensionData == null) { null } else { readCertificateTypeExtensionClient(extensionData) })
    }

    static public func getServerCertificateTypeExtensionServer(extensions: Hashtable): Int16 {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_server_certificate_type)
    return (if(extensionData == null) { -1 } else { readCertificateTypeExtensionServer(extensionData) })
    }

    static public func getServerNameExtensionClient(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_server_name)
    return (if(extensionData == null) { null } else { readServerNameExtensionClient(extensionData) })
    }

    static public func getSignatureAlgorithmsExtension(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_signature_algorithms)
    return (if(extensionData == null) { null } else { readSignatureAlgorithmsExtension(extensionData) })
    }

    static public func getSignatureAlgorithmsCertExtension(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_signature_algorithms_cert)
    return (if(extensionData == null) { null } else { readSignatureAlgorithmsCertExtension(extensionData) })
    }

    static public func getStatusRequestExtension(extensions: Hashtable): CertificateStatusRequest {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_status_request)
    return (if(extensionData == null) { null } else { readStatusRequestExtension(extensionData) })
    }

    static public func getStatusRequestV2Extension(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_status_request_v2)
    return (if(extensionData == null) { null } else { readStatusRequestV2Extension(extensionData) })
    }

    static public func getSupportedGroupsExtension(extensions: Hashtable): Array<Int64> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_supported_groups)
    return (if(extensionData == null) { null } else { readSupportedGroupsExtension(extensionData) })
    }

    static public func getSupportedPointFormatsExtension(extensions: Hashtable): Array<Int16> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_ec_point_formats)
    return (if(extensionData == null) { null } else { readSupportedPointFormatsExtension(extensionData) })
    }

    static public func getSupportedVersionsExtensionClient(extensions: Hashtable): Array<ProtocolVersion> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_supported_versions)
    return (if(extensionData == null) { null } else { readSupportedVersionsExtensionClient(extensionData) })
    }

    static public func getSupportedVersionsExtensionServer(extensions: Hashtable): ProtocolVersion {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_supported_versions)
    return (if(extensionData == null) { null } else { readSupportedVersionsExtensionServer(extensionData) })
    }

    static public func getTrustedCAKeysExtensionClient(extensions: Hashtable): Vector {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_trusted_ca_keys)
    return (if(extensionData == null) { null } else { readTrustedCAKeysExtensionClient(extensionData) })
    }

    static public func hasClientCertificateURLExtension(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_client_certificate_url)
    return (if(extensionData == null) { false } else { readClientCertificateURLExtension(extensionData) })
    }

    static public func hasEarlyDataIndication(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_early_data)
    return (if(extensionData == null) { false } else { readEarlyDataIndication(extensionData) })
    }

    static public func hasEncryptThenMACExtension(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_encrypt_then_mac)
    return (if(extensionData == null) { false } else { readEncryptThenMACExtension(extensionData) })
    }

    static public func hasExtendedMasterSecretExtension(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_extended_master_secret)
    return (if(extensionData == null) { false } else { readExtendedMasterSecretExtension(extensionData) })
    }

    static public func hasServerNameExtensionServer(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_server_name)
    return (if(extensionData == null) { false } else { readServerNameExtensionServer(extensionData) })
    }

    static public func hasPostHandshakeAuthExtension(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_post_handshake_auth)
    return (if(extensionData == null) { false } else { readPostHandshakeAuthExtension(extensionData) })
    }

    static public func hasTruncatedHMacExtension(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_truncated_hmac)
    return (if(extensionData == null) { false } else { readTruncatedHMacExtension(extensionData) })
    }

    static public func hasTrustedCAKeysExtensionServer(extensions: Hashtable): Bool {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_trusted_ca_keys)
    return (if(extensionData == null) { false } else { readTrustedCAKeysExtensionServer(extensionData) })
    }

    static public func createALPNExtensionClient(protocolNameList: Vector): Array<Int8> {
    if (protocolNameList == null || protocolNameList.size < 1)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    for (i in 0..protocolNameList.size) {
        let protocolName: ProtocolName = (protocolNameList.elementAt(i) as ProtocolName)
        protocolName.encode(buf)
    }
    return patchOpaque16(buf)
    }

    static public func createALPNExtensionServer(protocolName: ProtocolName): Array<Int8> {
    let protocol_name_list: Vector = Vector()
    protocol_name_list.addElement(protocolName)
    return createALPNExtensionClient(protocol_name_list)
    }

    static public func createCertificateAuthoritiesExtension(authorities: Vector): Array<Int8> {
    if (null == authorities || authorities.size == 0)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    for (i in 0..authorities.size) {
        let authority: X500Name = (authorities.elementAt(i) as X500Name)
        let derEncoding: Array<Int8> = authority.getEncoded(ASN1Encoding.DER)
        TlsUtils.writeOpaque16(derEncoding, buf)
    }
    return patchOpaque16(buf)
    }

    static public func createCertificateTypeExtensionClient(certificateTypes: Array<Int16>): Array<Int8> {
    if (TlsUtils.isNullOrEmpty(certificateTypes) || certificateTypes.size > 255)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeUint8ArrayWithUint8Length(certificateTypes)
    }

    static public func createCertificateTypeExtensionServer(certificateType: Int16): Array<Int8> {
    return TlsUtils.encodeUint8(certificateType)
    }

    static public func createClientCertificateURLExtension(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createCompressCertificateExtension(algorithms: Array<Int64>): Array<Int8> {
    if (TlsUtils.isNullOrEmpty(algorithms) || algorithms.size > 127)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeUint16ArrayWithUint8Length(algorithms)
    }

    static public func createConnectionIDExtension(connectionID: Array<Int8>): Array<Int8> {
    if (connectionID == null)            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeOpaque8(connectionID)
    }

    static public func createCookieExtension(cookie: Array<Int8>): Array<Int8> {
    if (TlsUtils.isNullOrEmpty(cookie) || cookie.size >= (1 << 16))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeOpaque16(cookie)
    }

    static public func createEarlyDataIndication(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createEarlyDataMaxSize(maxSize: Int64): Array<Int8> {
    return TlsUtils.encodeUint32(maxSize)
    }

    static public func createEmptyExtensionData(): Array<Int8> {
    return TlsUtils.EMPTY_BYTES
    }

    static public func createEncryptThenMACExtension(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createExtendedMasterSecretExtension(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createHeartbeatExtension(heartbeatExtension: HeartbeatExtension): Array<Int8> {
    if (heartbeatExtension == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    heartbeatExtension.encode(buf)
    return buf.toByteArray()
    }

    static public func createKeyShareClientHello(clientShares: Vector): Array<Int8> {
    if (clientShares == null || clientShares.size == 0)        {
            return TlsUtils.encodeUint16(0) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    for (i in 0..clientShares.size) {
        let clientShare: KeyShareEntry = (clientShares.elementAt(i) as KeyShareEntry)
        clientShare.encode(buf)
    }
    return patchOpaque16(buf)
    }

    static public func createKeyShareHelloRetryRequest(namedGroup: Int64): Array<Int8> {
    return TlsUtils.encodeUint16(namedGroup)
    }

    static public func createKeyShareServerHello(serverShare: KeyShareEntry): Array<Int8> {
    if (serverShare == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    serverShare.encode(buf)
    return buf.toByteArray()
    }

    static public func createMaxFragmentLengthExtension(maxFragmentLength: Int16): Array<Int8> {
    return TlsUtils.encodeUint8(maxFragmentLength)
    }

    static public func createOIDFiltersExtension(filters: Hashtable): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    if (null != filters)        {
            Enumeration keys = filters.keys();
            while (keys.hasMoreElements())
            {
                ASN1ObjectIdentifier certificateExtensionOID = (ASN1ObjectIdentifier)keys.nextElement();
                byte[] certificateExtensionValues = (byte[])filters[certificateExtensionOID];

                if (null == certificateExtensionOID || null == certificateExtensionValues)
                {
                    throw new TlsFatalAlert(AlertDescription.internal_error);
                }

                byte[] derEncoding = certificateExtensionOID.getEncoded(ASN1Encoding.DER);
                TlsUtils.writeOpaque8(derEncoding, buf);

                TlsUtils.writeOpaque16(certificateExtensionValues, buf) {
        ;
            }
    }
    return patchOpaque16(buf)
    }

    static public func createPaddingExtension(dataLength: Int64): Array<Int8> {
    TlsUtils.checkUint16(dataLength)
    return Array<Int8>(dataLength)
    }

    static public func createPostHandshakeAuthExtension(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createPreSharedKeyClientHello(offeredPsks: OfferedPsks): Array<Int8> {
    if (offeredPsks == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    offeredPsks.encode(buf)
    return buf.toByteArray()
    }

    static public func createPreSharedKeyServerHello(selectedIdentity: Int64): Array<Int8> {
    return TlsUtils.encodeUint16(selectedIdentity)
    }

    static public func createPSKKeyExchangeModesExtension(modes: Array<Int16>): Array<Int8> {
    if (TlsUtils.isNullOrEmpty(modes) || modes.size > 255)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeUint8ArrayWithUint8Length(modes)
    }

    static public func createRecordSizeLimitExtension(recordSizeLimit: Int64): Array<Int8> {
    if (recordSizeLimit < 64)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeUint16(recordSizeLimit)
    }

    static public func createServerNameExtensionClient(serverNameList: Vector): Array<Int8> {
    if (serverNameList == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    new ServerNameList(serverNameList).encode(buf)
    return buf.toByteArray()
    }

    static public func createServerNameExtensionServer(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createSignatureAlgorithmsExtension(supportedSignatureAlgorithms: Vector): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    TlsUtils.encodeSupportedSignatureAlgorithms(supportedSignatureAlgorithms, buf)
    return buf.toByteArray()
    }

    static public func createSignatureAlgorithmsCertExtension(supportedSignatureAlgorithms: Vector): Array<Int8> {
    return createSignatureAlgorithmsExtension(supportedSignatureAlgorithms)
    }

    static public func createStatusRequestExtension(statusRequest: CertificateStatusRequest): Array<Int8> {
    if (statusRequest == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    statusRequest.encode(buf)
    return buf.toByteArray()
    }

    static public func createStatusRequestV2Extension(statusRequestV2: Vector): Array<Int8> {
    if (statusRequestV2 == null || statusRequestV2.size == 0)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    for (i in 0..statusRequestV2.size) {
        let entry: CertificateStatusRequestItemV2 = (statusRequestV2.elementAt(i) as CertificateStatusRequestItemV2)
        entry.encode(buf)
    }
    return patchOpaque16(buf)
    }

    static public func createSupportedGroupsExtension(namedGroups: Vector): Array<Int8> {
    if (namedGroups == null || namedGroups.size == 0)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let count: Int64 = namedGroups.size
    let values: Array<Int64> = Array<Int64>(count)
    for (i in 0..count) {
        values[i] = ((Integer)namedGroups.elementAt(i)).intValue()
    }
    return TlsUtils.encodeUint16ArrayWithUint16Length(values)
    }

    static public func createSupportedPointFormatsExtension(ecPointFormats: Array<Int16>): Array<Int8> {
    if (ecPointFormats == null || !Arrays.contains(ecPointFormats, ECPointFormat.uncompressed))        {
            /*
             * RFC 4492 5.1. If the Supported Point Formats Extension is indeed sent, it MUST
             * contain the value 0 (uncompressed) as one of the items in the list of point formats.
             */

            // NOTE: We add it at the start (highest preference)
            ecPointFormats = Arrays.prepend(ecPointFormats, ECPointFormat.uncompressed) {
    }
    return TlsUtils.encodeUint8ArrayWithUint8Length(ecPointFormats)
    }

    static public func createSupportedVersionsExtensionClient(versions: Array<ProtocolVersion>): Array<Int8> {
    if (TlsUtils.isNullOrEmpty(versions) || versions.size > 127)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let count: Int64 = versions.size
    let data: Array<Int8> = Array<Int8>(1 + count * 2)
    TlsUtils.writeUint8(count * 2, data, 0)
    for (i in 0..count) {
        TlsUtils.writeVersion((ProtocolVersion)versions[i], data, 1 + i * 2)
    }
    return data
    }

    static public func createSupportedVersionsExtensionServer(selectedVersion: ProtocolVersion): Array<Int8> {
    return TlsUtils.encodeVersion(selectedVersion)
    }

    static public func createTruncatedHMacExtension(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func createTrustedCAKeysExtensionClient(trustedAuthoritiesList: Vector): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    // Placeholder for length
    or length        TlsUtils.writeUint16(0, buf)
    if (trustedAuthoritiesList != null)        {
            for (int i = 0; i < trustedAuthoritiesList.size; ++i)
            {
                TrustedAuthority entry = (TrustedAuthority)trustedAuthoritiesList.elementAt(i);
                entry.encode(buf) {
        ;
            }
    }
    return patchOpaque16(buf)
    }

    static public func createTrustedCAKeysExtensionServer(): Array<Int8> {
    return createEmptyExtensionData()
    }

    static public func readEmptyExtensionData(extensionData: Array<Int8>): Bool {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size != 0)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return true
    }

    static public func readALPNExtensionClient(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let protocol_name_list: Vector = Vector()
    while (buf.available() > 0)        {
            ProtocolName protocolName = ProtocolName.parse(buf);

            protocol_name_list.addElement(protocolName) {
    }
    return protocol_name_list
    }

    static public func readALPNExtensionServer(extensionData: Array<Int8>): ProtocolName {
    let protocol_name_list: Vector = readALPNExtensionClient(extensionData)
    if (protocol_name_list.size != 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return (protocol_name_list.elementAt(0) as ProtocolName)
    }

    static public func readCertificateAuthoritiesExtension(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size < 5)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let authorities: Vector = Vector()
    while (buf.available() > 0)        {
            byte[] derEncoding = TlsUtils.readOpaque16(buf, 1);
            ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
            X500Name ca = X500Name.getInstance(asn1);
            TlsUtils.requireDEREncoding(ca, derEncoding);
            authorities.addElement(ca) {
    }
    return authorities
    }

    static public func readCertificateTypeExtensionClient(extensionData: Array<Int8>): Array<Int16> {
    let certificateTypes: Array<Int16> = TlsUtils.decodeUint8ArrayWithUint8Length(extensionData)
    if (certificateTypes.size < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return certificateTypes
    }

    static public func readCertificateTypeExtensionServer(extensionData: Array<Int8>): Int16 {
    return TlsUtils.decodeUint8(extensionData)
    }

    static public func readClientCertificateURLExtension(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readCompressCertificateExtension(extensionData: Array<Int8>): Array<Int64> {
    let algorithms: Array<Int64> = TlsUtils.decodeUint16ArrayWithUint8Length(extensionData)
    if (algorithms.size < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return algorithms
    }

    static public func readConnectionIDExtension(extensionData: Array<Int8>): Array<Int8> {
    return TlsUtils.decodeOpaque8(extensionData)
    }

    static public func readCookieExtension(extensionData: Array<Int8>): Array<Int8> {
    return TlsUtils.decodeOpaque16(extensionData, 1)
    }

    static public func readEarlyDataIndication(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readEarlyDataMaxSize(extensionData: Array<Int8>): Int64 {
    return TlsUtils.decodeUint32(extensionData)
    }

    static public func readEncryptThenMACExtension(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readExtendedMasterSecretExtension(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readHeartbeatExtension(extensionData: Array<Int8>): HeartbeatExtension {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let heartbeatExtension: HeartbeatExtension = HeartbeatExtension.parse(buf)
    TlsProtocol.assertEmpty(buf)
    return heartbeatExtension
    }

    static public func readKeyShareClientHello(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    // * TODO[tls13] Clients MUST NOT offer multiple KeyShareEntry values for the same group.
         * Clients MUST NOT offer any KeyShareEntry values for groups not listed in the client's
         * "supported_groups" extension. Servers MAY check for violations of these rules and abort
         * the handshake with an "illegal_parameter" alert if one is violated.
    // ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let clientShares: Vector = Vector()
    while (buf.available() > 0)        {
            KeyShareEntry clientShare = KeyShareEntry.parse(buf);

            clientShares.addElement(clientShare) {
    }
    return clientShares
    }

    static public func readKeyShareHelloRetryRequest(extensionData: Array<Int8>): Int64 {
    return TlsUtils.decodeUint16(extensionData)
    }

    static public func readKeyShareServerHello(extensionData: Array<Int8>): KeyShareEntry {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let serverShare: KeyShareEntry = KeyShareEntry.parse(buf)
    TlsProtocol.assertEmpty(buf)
    return serverShare
    }

    static public func readMaxFragmentLengthExtension(extensionData: Array<Int8>): Int16 {
    return TlsUtils.decodeUint8(extensionData)
    }

    static public func readOIDFiltersExtension(extensionData: Array<Int8>): Hashtable {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size < 2)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let filters: Hashtable = Hashtable()
    while (buf.available() > 0)        {
            byte[] derEncoding = TlsUtils.readOpaque8(buf, 1);
            ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
            ASN1ObjectIdentifier certificateExtensionOID = ASN1ObjectIdentifier.getInstance(asn1);
            TlsUtils.requireDEREncoding(certificateExtensionOID, derEncoding);

            if (filters.containsKey(certificateExtensionOID))
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter);
            }

            byte[] certificateExtensionValues = TlsUtils.readOpaque16(buf);

            filters.put(certificateExtensionOID, certificateExtensionValues) {
    }
    return filters
    }

    static public func readPaddingExtension(extensionData: Array<Int8>): Int64 {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let diff: Int64 = 0
    for (i in 0..extensionData.size) {
        diff |= extensionData[i]
    }
    if (diff != 0)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return extensionData.size
    }

    static public func readPostHandshakeAuthExtension(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readPreSharedKeyClientHello(extensionData: Array<Int8>): OfferedPsks {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let offeredPsks: OfferedPsks = OfferedPsks.parse(buf)
    TlsProtocol.assertEmpty(buf)
    return offeredPsks
    }

    static public func readPreSharedKeyServerHello(extensionData: Array<Int8>): Int64 {
    return TlsUtils.decodeUint16(extensionData)
    }

    static public func readPSKKeyExchangeModesExtension(extensionData: Array<Int8>): Array<Int16> {
    let modes: Array<Int16> = TlsUtils.decodeUint8ArrayWithUint8Length(extensionData)
    if (modes.size < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return modes
    }

    static public func readRecordSizeLimitExtension(extensionData: Array<Int8>): Int64 {
    let recordSizeLimit: Int64 = TlsUtils.decodeUint16(extensionData)
    if (recordSizeLimit < 64)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return recordSizeLimit
    }

    static public func readServerNameExtensionClient(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let serverNameList: ServerNameList = ServerNameList.parse(buf)
    TlsProtocol.assertEmpty(buf)
    return serverNameList.getServerNameList()
    }

    static public func readServerNameExtensionServer(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readSignatureAlgorithmsExtension(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let supported_signature_algorithms: Vector = TlsUtils.parseSupportedSignatureAlgorithms(buf)
    TlsProtocol.assertEmpty(buf)
    return supported_signature_algorithms
    }

    static public func readSignatureAlgorithmsCertExtension(extensionData: Array<Int8>): Vector {
    return readSignatureAlgorithmsExtension(extensionData)
    }

    static public func readStatusRequestExtension(extensionData: Array<Int8>): CertificateStatusRequest {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let statusRequest: CertificateStatusRequest = CertificateStatusRequest.parse(buf)
    TlsProtocol.assertEmpty(buf)
    return statusRequest
    }

    static public func readStatusRequestV2Extension(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size < 3)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let statusRequestV2: Vector = Vector()
    while (buf.available() > 0)        {
            CertificateStatusRequestItemV2 entry = CertificateStatusRequestItemV2.parse(buf);
            statusRequestV2.add(entry) {
    }
    return statusRequestV2
    }

    static public func readSupportedGroupsExtension(extensionData: Array<Int8>): Array<Int64> {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length < 2 || (length & 1) != 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let namedGroups: Array<Int64> = TlsUtils.readUint16Array(length / 2, buf)
    TlsProtocol.assertEmpty(buf)
    return namedGroups
    }

    static public func readSupportedPointFormatsExtension(extensionData: Array<Int8>): Array<Int16> {
    let ecPointFormats: Array<Int16> = TlsUtils.decodeUint8ArrayWithUint8Length(extensionData)
    if (!Arrays.contains(ecPointFormats, ECPointFormat.uncompressed))        {
            /*
             * RFC 4492 5.1. If the Supported Point Formats Extension is indeed sent, it MUST
             * contain the value 0 (uncompressed) as one of the items in the list of point formats.
             */
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return ecPointFormats
    }

    static public func readSupportedVersionsExtensionClient(extensionData: Array<Int8>): Array<ProtocolVersion> {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size < 3 || extensionData.size > 255 || (extensionData.size & 1) == 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let length: Int64 = TlsUtils.readUint8(extensionData, 0)
    if (length != (extensionData.size - 1))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let count: Int64 = length / 2
    let versions: Array<ProtocolVersion> = Array<ProtocolVersion>(count)
    for (i in 0..count) {
        versions[i] = TlsUtils.readVersion(extensionData, 1 + i * 2)
    }
    return versions
    }

    static public func readSupportedVersionsExtensionServer(extensionData: Array<Int8>): ProtocolVersion {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size != 2)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return TlsUtils.readVersion(extensionData, 0)
    }

    static public func readTruncatedHMacExtension(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func readTrustedCAKeysExtensionClient(extensionData: Array<Int8>): Vector {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    if (extensionData.size < 2)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let buf: ByteArrayInputStream = ByteArrayInputStream(extensionData)
    let length: Int64 = TlsUtils.readUint16(buf)
    if (length != (extensionData.size - 2))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let trusted_authorities_list: Vector = Vector()
    while (buf.available() > 0)        {
            TrustedAuthority entry = TrustedAuthority.parse(buf);
            trusted_authorities_list.addElement(entry) {
    }
    return trusted_authorities_list
    }

    static public func readTrustedCAKeysExtensionServer(extensionData: Array<Int8>): Bool {
    return readEmptyExtensionData(extensionData)
    }

    static public func patchOpaque16(buf: ByteArrayOutputStream): Array<Int8> {
    let length: Int64 = buf.size - 2
    TlsUtils.checkUint16(length)
    let extensionData: Array<Int8> = buf.toByteArray()
    TlsUtils.writeUint16(length, extensionData, 0)
    return extensionData
    }

}