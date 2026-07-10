// TlsECCUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsECCUtils
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::util::Arrays
use std::io

class TlsECCUtils {

    static public func createNamedECConfig(context: TlsContext, namedGroup: Int64): TlsECConfig {
    if (NamedGroup.getCurveBits(namedGroup) < 1)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsECConfig(namedGroup)
    }

    static public func getMinimumCurveBits(cipherSuite: Int64): Int64 {
    // * NOTE: This mechanism was added to support a minimum bit-size requirement mooted in early
         * drafts of RFC 8442. This requirement was removed in later drafts, so this mechanism is
         * currently somewhat trivial.
    // return isECCCipherSuite(cipherSuite) ? 1 : 0;
    }

    static public func isECCCipherSuite(cipherSuite: Int64): Bool {
    match (TlsUtils.getKeyExchangeAlgorithm(cipherSuite)) {
        case KeyExchangeAlgorithm.ECDH_anon =>
        case KeyExchangeAlgorithm.ECDH_ECDSA =>
        case KeyExchangeAlgorithm.ECDH_RSA =>
        case KeyExchangeAlgorithm.ECDHE_ECDSA =>
        case KeyExchangeAlgorithm.ECDHE_PSK =>
        case KeyExchangeAlgorithm.ECDHE_RSA =>
        case KeyExchangeAlgorithm.GOSTR341112_256 =>
        return true
    }
    }

    static public func checkPointEncoding(namedGroup: Int64, encoding: Array<Int8>) {
    if (TlsUtils.isNullOrEmpty(encoding))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    match (namedGroup) {
        case NamedGroup.x25519 =>
        case NamedGroup.x448 =>
        return
    }
    match (encoding[0])        {
        case 0x04: // uncompressed
            return;

        case 0x00: // infinity
        case 0x02: // compressed
        case 0x03: // compressed
        case 0x06: // hybrid
        case 0x07: // hybrid
        default:
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    }

    static public func receiveECDHConfig(context: TlsContext, input: InputStream): TlsECConfig {
    let curveType: Int16 = TlsUtils.readUint8(input)
    if (curveType != ECCurveType.named_curve)        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    let namedGroup: Int64 = TlsUtils.readUint16(input)
    if (NamedGroup.refersToAnECDHCurve(namedGroup))        {
            int[] clientSupportedGroups = context.getSecurityParametersHandshake().getClientSupportedGroups();
            if (null == clientSupportedGroups || Arrays.contains(clientSupportedGroups, namedGroup))
            {
                return new TlsECConfig(namedGroup) {
        ;
            }
    }
    throw TlsFatalAlert(AlertDescription.illegal_parameter)
    }

    static public func writeECConfig(ecConfig: TlsECConfig, output: OutputStream) {
    writeNamedECParameters(ecConfig.getNamedGroup(), output)
    }

    static public func writeNamedECParameters(namedGroup: Int64, output: OutputStream) {
    if (!NamedGroup.refersToASpecificCurve(namedGroup))        {
            /*
             * RFC 4492 5.4. All those values of NamedCurve are allowed that refer to a specific
             * curve. Values of NamedCurve that indicate support for a class of explicitly defined
             * curves are not allowed here [...].
             */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    TlsUtils.writeUint8(ECCurveType.named_curve, output)
    TlsUtils.checkUint16(namedGroup)
    TlsUtils.writeUint16(namedGroup, output)
    }

}