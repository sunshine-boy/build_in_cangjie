// OpenPGPKeyReader.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPKeyReader
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::openpgp::PGPMarker
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPUtil
use bouncycastle::util::Strings
use bouncycastle::util::io::Streams
use std::collection
use std::io

class OpenPGPKeyReader {

    public func parseCertificate(armored: String): OpenPGPCertificate {
    let certificate: OpenPGPCertificate = parseKeyOrCertificate(armored)
    if (certificate instanceof OpenPGPKey)        {
            throw new IOException("Could not parse OpenPGPCertificate: Is OpenPGPKey.") {
    }
    return certificate
    }

    public func parseCertificateOrKey(armored: String): OpenPGPCertificate {
    return parseKeyOrCertificate(armored)
    }

    public func parseKeyOrCertificate(armored: String): OpenPGPCertificate {
    return parseKeyOrCertificate(Strings.toUTF8ByteArray(armored))
    }

    public func parseKey(armored: String): OpenPGPKey {
    return parseKey(Strings.toUTF8ByteArray(armored))
    }

    public func parseKeysOrCertificates(armored: String): OpenPGPCertificate {
    return parseKeysOrCertificates(Strings.toUTF8ByteArray(armored))
    }

    public func parseCertificates(armored: String): OpenPGPCertificate {
    return parseCertificates(Strings.toUTF8ByteArray(armored))
    }

    public func parseKeys(armored: String): OpenPGPKey {
    return parseKeys(Strings.toUTF8ByteArray(armored))
    }

}