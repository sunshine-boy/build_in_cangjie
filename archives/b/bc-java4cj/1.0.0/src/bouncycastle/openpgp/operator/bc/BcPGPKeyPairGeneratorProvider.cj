// BcPGPKeyPairGeneratorProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::generators::Ed448KeyPairGenerator
use bouncycastle::crypto::generators::RSAKeyPairGenerator
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::generators::X448KeyPairGenerator
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::params::Ed448KeyGenerationParameters
use bouncycastle::crypto::params::RSAKeyGenerationParameters
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X448KeyGenerationParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::operator::PGPKeyPairGenerator
use bouncycastle::openpgp::operator::PGPKeyPairGeneratorProvider
use std::collection
use std::math
use std::security

class BcPGPKeyPairGeneratorProvider {

    public func get(version: Int64, creationTime: Date): PGPKeyPairGenerator {
    return BcPGPKeyPairGenerator(version, creationTime, random)
    }

    public func setSecureRandom(random: SecureRandom): BcPGPKeyPairGeneratorProvider {
    this.random = random
    return this
    }

    public func generateRsaKeyPair(exponent: BigInt, bitStrength: Int64): PGPKeyPair {
    let gen: RSAKeyPairGenerator = RSAKeyPairGenerator()
    gen.init(new RSAKeyGenerationParameters(exponent, random, bitStrength, 100))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.RSA_GENERAL, keyPair, creationTime)
    }

    public func generateEd25519KeyPair(): PGPKeyPair {
    let gen: Ed25519KeyPairGenerator = Ed25519KeyPairGenerator()
    gen.init(new Ed25519KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.Ed25519, keyPair, creationTime)
    }

    public func generateEd448KeyPair(): PGPKeyPair {
    let gen: Ed448KeyPairGenerator = Ed448KeyPairGenerator()
    gen.init(new Ed448KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.Ed448, keyPair, creationTime)
    }

    public func generateX25519KeyPair(): PGPKeyPair {
    let gen: X25519KeyPairGenerator = X25519KeyPairGenerator()
    gen.init(new X25519KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.X25519, keyPair, creationTime)
    }

    public func generateX448KeyPair(): PGPKeyPair {
    let gen: X448KeyPairGenerator = X448KeyPairGenerator()
    gen.init(new X448KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.X448, keyPair, creationTime)
    }

    public func generateLegacyEd25519KeyPair(): PGPKeyPair {
    if (version == PublicKeyPacket.VERSION_6)            {
                throw new PGPException("An implementation MUST NOT generate a v6 LegacyEd25519 key pair.") {
    }
    let gen: Ed25519KeyPairGenerator = Ed25519KeyPairGenerator()
    gen.init(new Ed25519KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.EDDSA_LEGACY, keyPair, creationTime)
    }

    public func generateLegacyX25519KeyPair(): PGPKeyPair {
    if (version == PublicKeyPacket.VERSION_6)            {
                throw new PGPException("An implementation MUST NOT generate a v6 LegacyX25519 key pair.") {
    }
    let gen: X25519KeyPairGenerator = X25519KeyPairGenerator()
    gen.init(new X25519KeyGenerationParameters(random))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.ECDH, keyPair, creationTime)
    }

    public func generateECDHKeyPair(curveOID: ASN1ObjectIdentifier): PGPKeyPair {
    let gen: ECKeyPairGenerator = ECKeyPairGenerator()
    gen.init(new ECKeyGenerationParameters(                new ECNamedDomainParameters(curveOID, getNamedCurveByOid(curveOID)),                CryptoServicesRegistrar.getSecureRandom()))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.ECDH, keyPair, creationTime)
    }

    public func generateECDSAKeyPair(curveOID: ASN1ObjectIdentifier): PGPKeyPair {
    let gen: ECKeyPairGenerator = ECKeyPairGenerator()
    gen.init(new ECKeyGenerationParameters(                new ECNamedDomainParameters(curveOID, getNamedCurveByOid(curveOID)),                CryptoServicesRegistrar.getSecureRandom()))
    let keyPair: AsymmetricCipherKeyPair = gen.generateKeyPair()
    return BcPGPKeyPair(version, PublicKeyAlgorithmTags.ECDSA, keyPair, creationTime)
    }

    static public func getNamedCurveByOid(oid: ASN1ObjectIdentifier): X9ECParameters {
    let params: X9ECParameters = CustomNamedCurves.getByOID(oid)
    if (params == null)        {
            params = ECNamedCurveTable.getByOID(oid) {
    }
    return params
    }

}