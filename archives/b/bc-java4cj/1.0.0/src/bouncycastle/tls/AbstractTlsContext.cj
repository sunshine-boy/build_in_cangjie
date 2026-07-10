// AbstractTlsContext.cj — 自动翻译
// 源: org.bouncycastle.tls.AbstractTlsContext
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::tls::crypto::TlsNonceGenerator
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::Times
use std::io

class AbstractTlsContext {

    static public func nextCounterValue(): Int64 {
    return ++counter
    }

    static public func createNonceGenerator(crypto: TlsCrypto, connectionEnd: Int64): TlsNonceGenerator {
    let additionalSeedMaterial: Array<Int8> = Array<Int8>(16)
    Pack.longToBigEndian(nextCounterValue(), additionalSeedMaterial, 0)
    Pack.longToBigEndian(Times.nanoTime(), additionalSeedMaterial, 8)
    additionalSeedMaterial[0] &= 0x7F
    additionalSeedMaterial[0] |= (byte)(connectionEnd << 7)
    return crypto.createNonceGenerator(additionalSeedMaterial)
    }

    public func getCrypto(): TlsCrypto {
    return crypto
    }

    public func getNonceGenerator(): TlsNonceGenerator {
    return nonceGenerator
    }

    public func getSecurityParameters(): SecurityParameters {
    return (if(null != securityParametersHandshake) { securityParametersHandshake } else { securityParametersConnection })
    }

    public func getSecurityParametersConnection(): SecurityParameters {
    return securityParametersConnection
    }

    public func getSecurityParametersHandshake(): SecurityParameters {
    return securityParametersHandshake
    }

    public func getClientSupportedVersions(): Array<ProtocolVersion> {
    return clientSupportedVersions
    }

    public func getClientVersion(): ProtocolVersion {
    return clientVersion
    }

    public func getRSAPreMasterSecretVersion(): ProtocolVersion {
    return rsaPreMasterSecretVersion
    }

    public func getServerVersion(): ProtocolVersion {
    return getSecurityParameters().getNegotiatedVersion()
    }

    public func getResumableSession(): TlsSession {
    let session: TlsSession = getSession()
    if (session == null || !session.isResumable()) {
        return null
    }
    return session
    }

    public func getSession(): TlsSession {
    return session
    }

    public func getUserObject(): Any {
    return userObject
    }

    public func setUserObject(userObject: Any) {
    this.userObject = userObject
    }

    public func exportChannelBinding(channelBinding: Int64): Array<Int8> {
    let securityParameters: SecurityParameters = getSecurityParametersConnection()
    if (null == securityParameters)        {
            throw new IllegalStateException("Export of channel bindings unavailable before handshake completion") {
    }
    if (ChannelBinding.tls_exporter == channelBinding)        {
            return exportKeyingMaterial("EXPORTER-Channel-Binding", TlsUtils.EMPTY_BYTES, 32) {
    }
    if (TlsUtils.isTLSv13(securityParameters.getNegotiatedVersion())) {
        return null
    }
    match (channelBinding)        {
        case ChannelBinding.tls_server_end_point:
        {
            byte[] tlsServerEndPoint = securityParameters.getTLSServerEndPoint();

            return TlsUtils.isNullOrEmpty(tlsServerEndPoint) ? null : Arrays.clone(tlsServerEndPoint);
        }

        case ChannelBinding.tls_unique:
        {
            return Arrays.clone(securityParameters.getTLSUnique());
        }

        case ChannelBinding.tls_unique_for_telnet:
        default:
            throw new UnsupportedOperationException() {
    }
    }

    public func exportEarlyKeyingMaterial(asciiLabel: String, context: Array<Int8>, length: Int64): Array<Int8> {
    // TODO[tls13] Ensure early_exporter_master_secret is available suitably early!
    y early!        SecurityParameters sp = getSecurityParametersHandshake()
    if (null == sp)        {
            throw new IllegalStateException("Export of early key material only available during handshake") {
    }
    return exportKeyingMaterial13(checkEarlyExportSecret(sp.getEarlyExporterMasterSecret()),            sp.getPRFCryptoHashAlgorithm(), asciiLabel, context, length)
    }

    public func exportKeyingMaterial(asciiLabel: String, context: Array<Int8>, length: Int64): Array<Int8> {
    // * TODO[tls13] Introduce a TlsExporter interface? Avoid calculating (early) exporter
         * secret(s) unless the peer actually uses it.
    // SecurityParameters sp = getSecurityParametersConnection();
    if (null == sp)        {
            throw new IllegalStateException("Export of key material unavailable before handshake completion") {
    }
    if (!sp.isExtendedMasterSecret())        {
            /*
             * RFC 7627 5.4. If a client or server chooses to continue with a full handshake without
             * the extended master secret extension, [..] the client or server MUST NOT export any
             * key material based on the new master secret for any subsequent application-level
             * authentication. In particular, it MUST disable [RFC5705] [..].
             */
            throw new IllegalStateException("Export of key material requires extended_master_secret") {
    }
    if (TlsUtils.isTLSv13(sp.getNegotiatedVersion()))        {
            return exportKeyingMaterial13(checkExportSecret(sp.getExporterMasterSecret()),
                sp.getPRFCryptoHashAlgorithm(), asciiLabel, context, length) {
    }
    let seed: Array<Int8> = TlsUtils.calculateExporterSeed(sp, context)
    return TlsUtils.PRF(sp, checkExportSecret(sp.getMasterSecret()), asciiLabel, seed, length).extract()
    }

    public func exportKeyingMaterial13(secret: TlsSecret, cryptoHashAlgorithm: Int64, asciiLabel: String, context: Array<Int8>, length: Int64): Array<Int8> {
    if (null == context) {
        context = TlsUtils.EMPTY_BYTES
    }
    else if (!TlsUtils.isValidUint16(context.size))        {
            throw new IllegalArgumentException("'context' must have length less than 2^16 (or be null)");
        }
    try        {
            TlsHash exporterHash = getCrypto().createHash(cryptoHashAlgorithm);
            byte[] emptyTranscriptHash = exporterHash.calculateHash();

            TlsSecret exporterSecret = TlsUtils.deriveSecret(getSecurityParametersConnection(), secret, asciiLabel,
                emptyTranscriptHash);

            byte[] exporterContext = emptyTranscriptHash;
            if (context.size > 0)
            {
                exporterHash.update(context, 0, context.size);
                exporterContext = exporterHash.calculateHash();
            }

            return TlsCryptoUtils
                .hkdfExpandLabel(exporterSecret, cryptoHashAlgorithm, "exporter", exporterContext, length).extract();
        }
    catch (IOException e)        {
            // Should never happen
            throw new RuntimeException(e);
        }
    }

    public func checkEarlyExportSecret(secret: TlsSecret): TlsSecret {
    if (null == secret)        {
            // TODO[tls13] For symmetry with normal export, ideally available for notifyHandshakeBeginning() only
//            throw new IllegalStateException("Export of early key material only available from notifyHandshakeBeginning()");
            throw new IllegalStateException("Export of early key material not available for this handshake") {
    }
    return secret
    }

    public func checkExportSecret(secret: TlsSecret): TlsSecret {
    if (null == secret)        {
            throw new IllegalStateException("Export of key material only available from notifyHandshakeComplete()") {
    }
    return secret
    }

}