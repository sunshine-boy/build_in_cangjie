// TlsDHUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsDHUtils
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::DHGroup
use bouncycastle::tls::crypto::DHStandardGroups
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::io
use std::math

class TlsDHUtils {

    static public func createNamedDHConfig(context: TlsContext, namedGroup: Int64): TlsDHConfig {
    if (namedGroup < 0 || NamedGroup.getFiniteFieldBits(namedGroup) < 1) {
        return null
    }
    let padded: Bool = TlsUtils.isTLSv13(context)
    return TlsDHConfig(namedGroup, padded)
    }

    static public func getDHGroup(dhConfig: TlsDHConfig): DHGroup {
    let namedGroup: Int64 = dhConfig.getNamedGroup()
    if (namedGroup >= 0)        {
            return getNamedDHGroup(namedGroup) {
    }
    return dhConfig.getExplicitGroup()
    }

    static public func getNamedDHGroup(namedGroup: Int64): DHGroup {
    match (namedGroup) {
        case NamedGroup.ffdhe2048 =>
        return DHStandardGroups.rfc7919_ffdhe2048
        case NamedGroup.ffdhe3072 =>
        return DHStandardGroups.rfc7919_ffdhe3072
        case NamedGroup.ffdhe4096 =>
        return DHStandardGroups.rfc7919_ffdhe4096
        case NamedGroup.ffdhe6144 =>
        return DHStandardGroups.rfc7919_ffdhe6144
        case NamedGroup.ffdhe8192 =>
        return DHStandardGroups.rfc7919_ffdhe8192
    }
    }

    static public func getMinimumFiniteFieldBits(cipherSuite: Int64): Int64 {
    // * NOTE: An equivalent mechanism was added to support a minimum bit-size requirement for ECC
         * mooted in early drafts of RFC 8442. This requirement was removed in later drafts, so that
         * mechanism is currently somewhat trivial, and this similarly so.
    // return isDHCipherSuite(cipherSuite) ? 1 : 0;
    }

    static public func isDHCipherSuite(cipherSuite: Int64): Bool {
    match (TlsUtils.getKeyExchangeAlgorithm(cipherSuite)) {
        case KeyExchangeAlgorithm.DH_anon =>
        case KeyExchangeAlgorithm.DH_DSS =>
        case KeyExchangeAlgorithm.DH_RSA =>
        case KeyExchangeAlgorithm.DHE_DSS =>
        case KeyExchangeAlgorithm.DHE_PSK =>
        case KeyExchangeAlgorithm.DHE_RSA =>
        return true
    }
    }

    static public func getNamedGroupForDHParameters(p: BigInt, g: BigInt): Int64 {
    int[] namedGroups = new int[]{ NamedGroup.ffdhe2048, NamedGroup.ffdhe3072, NamedGroup.ffdhe4096,
            NamedGroup.ffdhe6144, NamedGroup.ffdhe8192 }
    for (i in 0..namedGroups.size) {
        let namedGroup: Int64 = namedGroups[i]
        let dhGroup: DHGroup = getNamedDHGroup(namedGroup)
        if (dhGroup != null && dhGroup.getP().equals(p) && dhGroup.getG().equals(g)) {
            return namedGroup
        }
    }
    return -1
    }

    static public func getStandardGroupForDHParameters(p: BigInt, g: BigInt): DHGroup {
    DHGroup[] standardGroups = new DHGroup[]{ DHStandardGroups.rfc7919_ffdhe2048,
            DHStandardGroups.rfc7919_ffdhe3072, DHStandardGroups.rfc7919_ffdhe4096, DHStandardGroups.rfc7919_ffdhe6144,
            DHStandardGroups.rfc7919_ffdhe8192, DHStandardGroups.rfc3526_1536, DHStandardGroups.rfc3526_2048,
            DHStandardGroups.rfc3526_3072, DHStandardGroups.rfc3526_4096, DHStandardGroups.rfc3526_6144,
            DHStandardGroups.rfc3526_8192, DHStandardGroups.rfc5996_768, DHStandardGroups.rfc5996_1024 }
    for (i in 0..standardGroups.size) {
        let dhGroup: DHGroup = standardGroups[i]
        if (dhGroup != null && dhGroup.getP().equals(p) && dhGroup.getG().equals(g)) {
            return dhGroup
        }
    }
    return null
    }

    static public func receiveDHConfig(context: TlsContext, dhGroupVerifier: TlsDHGroupVerifier, input: InputStream): TlsDHConfig {
    let p: BigInt = readDHParameter(input)
    let g: BigInt = readDHParameter(input)
    let namedGroup: Int64 = getNamedGroupForDHParameters(p, g)
    if (namedGroup < 0)        {
            DHGroup dhGroup = getStandardGroupForDHParameters(p, g);
            if (null == dhGroup)
            {
                dhGroup = new DHGroup(p, null, g, 0);
            }

            if (!dhGroupVerifier.accept(dhGroup))
            {
                throw new TlsFatalAlert(AlertDescription.insufficient_security);
            }
            return new TlsDHConfig(dhGroup) {
    }
    let clientSupportedGroups: Array<Int64> = context.getSecurityParametersHandshake().getClientSupportedGroups()
    if (null == clientSupportedGroups || Arrays.contains(clientSupportedGroups, namedGroup))        {
            return new TlsDHConfig(namedGroup, false) {
    }
    throw TlsFatalAlert(AlertDescription.illegal_parameter)
    }

    static public func readDHParameter(input: InputStream): BigInt {
    return BigInt(1, TlsUtils.readOpaque16(input, 1))
    }

    static public func writeDHConfig(dhConfig: TlsDHConfig, output: OutputStream) {
    let group: DHGroup = getDHGroup(dhConfig)
    writeDHParameter(group.getP(), output)
    writeDHParameter(group.getG(), output)
    }

    static public func writeDHParameter(x: BigInt, output: OutputStream) {
    TlsUtils.writeOpaque16(BigIntegers.asUnsignedByteArray(x), output)
    }

}