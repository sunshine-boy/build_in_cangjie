// TlsImplUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.TlsImplUtils
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::ExporterLabel
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays

class TlsImplUtils {

    static public func isSSL(cryptoParams: TlsCryptoParameters): Bool {
    return cryptoParams.getServerVersion().isSSL()
    }

    static public func isTLSv10(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv10.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv11(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv11.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv12(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv12.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv13(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv13.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func calculateKeyBlock(cryptoParams: TlsCryptoParameters, length: Int64): Array<Int8> {
    let securityParameters: SecurityParameters = cryptoParams.getSecurityParametersHandshake()
    let master_secret: TlsSecret = securityParameters.getMasterSecret()
    let prfAlgorithm: Int64 = securityParameters.getPRFAlgorithm()
    let seed: Array<Int8> = Arrays.concatenate(securityParameters.getServerRandom(), securityParameters.getClientRandom())
    return master_secret.deriveUsingPRF(prfAlgorithm, ExporterLabel.key_expansion, seed, length).extract()
    }

}