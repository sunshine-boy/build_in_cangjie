// PGPKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPKeyPairGenerator
// 模块: bouncycastle::openpgp::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use std::collection
use std::math
use std::security

class PGPKeyPairGenerator {

    public func version(): key {
    @link org.bouncycastle.bcpg.PublicKeyPacket#VERSION_4
    }

    public func generatePrimaryKey(): PGPKeyPair {
    return generateEd25519KeyPair()
    }

    public func generateEncryptionSubkey(): PGPKeyPair {
    return generateX25519KeyPair().asSubkey(fingerPrintCalculator)
    }

    public func generateSigningSubkey(): PGPKeyPair {
    return generateEd25519KeyPair().asSubkey(fingerPrintCalculator)
    }

    public func generateRsaKeyPair(bitStrength: Int64): PGPKeyPair {
    return generateRsaKeyPair(0x10001, bitStrength)
    }

    public func generateNistP256ECDHKeyPair(): PGPKeyPair {
    return generateECDHKeyPair(SECObjectIdentifiers.secp256r1)
    }

    public func generateNistP384ECDHKeyPair(): PGPKeyPair {
    return generateECDHKeyPair(SECObjectIdentifiers.secp384r1)
    }

    public func generateNistP521ECDHKeyPair(): PGPKeyPair {
    return generateECDHKeyPair(SECObjectIdentifiers.secp521r1)
    }

    public func generateNistP256ECDSAKeyPair(): PGPKeyPair {
    return generateECDSAKeyPair(SECObjectIdentifiers.secp256r1)
    }

    public func generateNistP384ECDSAKeyPair(): PGPKeyPair {
    return generateECDSAKeyPair(SECObjectIdentifiers.secp384r1)
    }

    public func generateNistP521ECDSAKeyPair(): PGPKeyPair {
    return generateECDSAKeyPair(SECObjectIdentifiers.secp521r1)
    }

}