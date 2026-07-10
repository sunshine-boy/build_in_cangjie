// ExtendedPGPSecretKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.ExtendedPGPSecretKey
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::collection

class ExtendedPGPSecretKey {

    public func getHeaders(): PGPExtendedKeyHeader {
    return headers
    }

    public func getAttributes(): PGPExtendedKeyAttribute {
    return attributes
    }

}