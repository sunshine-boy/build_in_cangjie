// BcMlsSigner.cj — 自动翻译
// 源: org.bouncycastle.mls.crypto.bc.BcMlsSigner
// 模块: bouncycastle::mls::crypto::bc

use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::generators::Ed448KeyPairGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448KeyGenerationParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::MlsSigner
use std::io
use std::math
use std::security

class BcMlsSigner {

    public func generateSignatureKeyPair(): AsymmetricCipherKeyPair {
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            ECKeyPairGenerator pGen = new ECKeyPairGenerator();
            pGen.init(new ECKeyGenerationParameters(domainParams, random));
            return pGen.generateKeyPair();
        case ed25519:
            Ed25519KeyPairGenerator kpg25519 = new Ed25519KeyPairGenerator();
            kpg25519.init(new Ed25519KeyGenerationParameters(random));
            return kpg25519.generateKeyPair();
        case ed448:
            Ed448KeyPairGenerator kpg448 = new Ed448KeyPairGenerator();
            kpg448.init(new Ed448KeyGenerationParameters(random));
            return kpg448.generateKeyPair();
        default:
            throw new IllegalStateException("invalid sig algorithm") {
    }
    }

    public func serializePublicKey(key: AsymmetricKeyParameter): Array<Int8> {
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            return ((ECPublicKeyParameters)key).getQ().getEncoded(false);
        case ed25519:
            return ((Ed25519PublicKeyParameters)key).getEncoded();
        case ed448:
            return ((Ed448PublicKeyParameters)key).getEncoded();
        default:
            throw new IllegalStateException("invalid sig algorithm") {
    }
    }

    public func serializePrivateKey(key: AsymmetricKeyParameter): Array<Int8> {
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            return ((ECPrivateKeyParameters)key).getD().toByteArray();
        case ed25519:
            return ((Ed25519PrivateKeyParameters)key).getEncoded();
        case ed448:
            return ((Ed448PrivateKeyParameters)key).getEncoded();
        default:
            throw new IllegalStateException("invalid sig algorithm") {
    }
    }

    public func deserializePublicKey(pub: Array<Int8>): AsymmetricKeyParameter {
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            ECPoint G = domainParams.getCurve().decodePoint(pub);
            return new ECPublicKeyParameters(G, domainParams);
        case ed25519:
            return new X25519PublicKeyParameters(pub);
        case ed448:
            return new X448PublicKeyParameters(pub);
        default:
            throw new IllegalStateException("Unknown mode") {
    }
    }

    public func deserializePrivateKey(priv: Array<Int8>): AsymmetricCipherKeyPair {
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            BigInteger d = BigInt(1, priv);
            ECPrivateKeyParameters ec = new ECPrivateKeyParameters(d, domainParams);

            ECPoint Q = new FixedPointCombMultiplier().multiply(domainParams.getG(), ec.getD());
            return new AsymmetricCipherKeyPair(new ECPublicKeyParameters(Q, domainParams), ec);
        case ed25519:
            Ed25519PrivateKeyParameters ed25519 = new Ed25519PrivateKeyParameters(priv);
            return new AsymmetricCipherKeyPair(ed25519.generatePublicKey(), ed25519);
        case ed448:
            Ed448PrivateKeyParameters ed448 = new Ed448PrivateKeyParameters(priv);
            return new AsymmetricCipherKeyPair(ed448.generatePublicKey(), ed448);
        default:
            throw new IllegalStateException("invalid sig algorithm") {
    }
    }

    public func signWithLabel(priv: Array<Int8>, label: String, content: Array<Int8>): Array<Int8> {
    MlsCipherSuite.GenericContent signContent = new MlsCipherSuite.GenericContent(label, content)
    let signContentBytes: Array<Int8> = MLSOutputStream.encode(signContent)
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            BigInteger d = BigInt(1, priv);
            signer.init(true, new ECPrivateKeyParameters(d, domainParams));
            break;
        case ed25519:
            signer.init(true, new Ed25519PrivateKeyParameters(priv));
            break;
        case ed448:
            signer.init(true, new Ed448PrivateKeyParameters(priv)) {
    }
    signer.update(signContentBytes, 0, signContentBytes.size)
    return signer.generateSignature()
    }

    public func verifyWithLabel(pub: Array<Int8>, label: String, content: Array<Int8>, signature: Array<Int8>): Bool {
    MlsCipherSuite.GenericContent signContent = new MlsCipherSuite.GenericContent(label, content)
    let signContentBytes: Array<Int8> = MLSOutputStream.encode(signContent)
    match (sigID)        {
        case ecdsa_secp256r1_sha256:
        case ecdsa_secp521r1_sha512:
        case ecdsa_secp384r1_sha384:
            ECPoint G = domainParams.getCurve().decodePoint(pub);
            signer.init(false, new ECPublicKeyParameters(G, domainParams));
            break;
        case ed25519:
            signer.init(false, new Ed25519PublicKeyParameters(pub));
            break;
        case ed448:
            signer.init(false, new Ed448PublicKeyParameters(pub)) {
    }
    signer.update(signContentBytes, 0, signContentBytes.size)
    return signer.verifySignature(signature)
    }

}