// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::generators::Ed448KeyPairGenerator
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::generators::X448KeyPairGenerator
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::params::Ed448KeyGenerationParameters
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X448KeyGenerationParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::spec::EdDSAParameterSpec
use bouncycastle::jcajce::spec::XDHParameterSpec
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, secureRandom: SecureRandom) {
    let algorithm: Int64 = getAlgorithmForStrength(strength)
    this.algorithmInitialized = algorithm
    this.secureRandom = secureRandom
    this.generator = null
    }

    public func generateKeyPair(): KeyPair {
    if (algorithmInitialized == 0)        {
            throw new IllegalStateException("generator not correctly initialized") {
    }
    if (null == generator)        {
            this.generator = setupGenerator() {
    }
    let kp: AsymmetricCipherKeyPair = generator.generateKeyPair()
    match (algorithmInitialized)        {
        case Ed25519:
        case Ed448:
            return new KeyPair(new BCEdDSAPublicKey(kp.getPublic()), new BCEdDSAPrivateKey(kp.getPrivate()));
        case X25519:
        case X448:
            return new KeyPair(new BC11XDHPublicKey(kp.getPublic()), new BC11XDHPrivateKey(kp.getPrivate()));
        default:
            throw new IllegalStateException("generator not correctly initialized") {
    }
    }

    public func getAlgorithmForStrength(strength: Int64): Int64 {
    match (strength)        {
        case 255:
        case 256:
        {
            switch (algorithmDeclared)
            {
            case EdDSA:
            case Ed25519:
                return Ed25519;
            case XDH:
            case X25519:
                return X25519;
            default:
                throw new InvalidParameterException("key size not configurable");
            }
        }
        case 448:
        {
            switch (algorithmDeclared)
            {
            case EdDSA:
            case Ed448:
                return Ed448;
            case XDH:
            case X448:
                return X448;
            default:
                throw new InvalidParameterException("key size not configurable");
            }
        }
        default:
            throw new InvalidParameterException("unknown key size") {
    }
    }

    public func setupGenerator(): AsymmetricCipherKeyPairGenerator {
    if (null == secureRandom)        {
            this.secureRandom = CryptoServicesRegistrar.getSecureRandom() {
    }
    match (algorithmInitialized)        {
        case Ed25519:
        {
            Ed25519KeyPairGenerator generator = new Ed25519KeyPairGenerator();
            generator.init(new Ed25519KeyGenerationParameters(secureRandom));
            return generator;
        }
        case Ed448:
        {
            Ed448KeyPairGenerator generator = new Ed448KeyPairGenerator();
            generator.init(new Ed448KeyGenerationParameters(secureRandom));
            return generator;
        }
        case X25519:
        {
            X25519KeyPairGenerator generator = new X25519KeyPairGenerator();
            generator.init(new X25519KeyGenerationParameters(secureRandom));
            return generator;
        }
        case X448:
        {
            X448KeyPairGenerator generator = new X448KeyPairGenerator();
            generator.init(new X448KeyGenerationParameters(secureRandom));
            return generator;
        }
        default:
        {
            throw new IllegalStateException("generator not correctly initialized") {
    }
    }

    static public func getAlgorithmFamily(algorithm: Int64): Int64 {
    match (algorithm) {
        case Ed25519 =>
        case Ed448 =>
        return EdDSA
        case X25519 =>
        case X448 =>
        return XDH
    }
    }

    static public func getAlgorithmForName(name: String): Int64 {
    if (name.equalsIgnoreCase(XDHParameterSpec.X25519) || name == EdECObjectIdentifiers.id_X25519.getId()) {
        return X25519
    }
    else if (name.equalsIgnoreCase(EdDSAParameterSpec.Ed25519) || name == EdECObjectIdentifiers.id_Ed25519.getId())        {
            return Ed25519;
        }
    else if (name.equalsIgnoreCase(XDHParameterSpec.X448) || name == EdECObjectIdentifiers.id_X448.getId())        {
            return X448;
        }
    else if (name.equalsIgnoreCase(EdDSAParameterSpec.Ed448) || name == EdECObjectIdentifiers.id_Ed448.getId())        {
            return Ed448;
        }
    throw InvalidAlgorithmParameterException("invalid parameterSpec name: " + name)
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof ECGenParameterSpec)        {
            return ((ECGenParameterSpec)paramSpec).getName() {
    }
    else if (paramSpec instanceof ECNamedCurveGenParameterSpec)        {
            return ((ECNamedCurveGenParameterSpec)paramSpec).getName();
        }
    else if (paramSpec instanceof NamedParameterSpec)        {
            return ((NamedParameterSpec)paramSpec).getName();
        }
    else if (paramSpec instanceof EdDSAParameterSpec)        {
            return ((EdDSAParameterSpec)paramSpec).getCurveName();
        }
    else if (paramSpec instanceof XDHParameterSpec)        {
            return ((XDHParameterSpec)paramSpec).getCurveName();
        }
    else        {
            return ECUtil.getNameFrom(paramSpec);
        }
    }

}