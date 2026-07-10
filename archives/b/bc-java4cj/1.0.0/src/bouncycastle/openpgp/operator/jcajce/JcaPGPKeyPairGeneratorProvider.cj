// JcaPGPKeyPairGeneratorProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPairGeneratorProvider
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::spec::EdDSAParameterSpec
use bouncycastle::jcajce::spec::XDHParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::operator::PGPKeyPairGenerator
use bouncycastle::openpgp::operator::PGPKeyPairGeneratorProvider
use std::collection
use std::math
use std::security

class JcaPGPKeyPairGeneratorProvider {

    public func setProvider(provider: Provider): JcaPGPKeyPairGeneratorProvider {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JcaPGPKeyPairGeneratorProvider {
    this.secureRandom = random
    return this
    }

    public func get(version: Int64, creationTime: Date): PGPKeyPairGenerator {
    return JcaPGPKeyPairGenerator(version, creationTime, helper, secureRandom)
    }

    public func generateRsaKeyPair(exponent: BigInt, bitStrength: Int64): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("RSA");
                gen.initialize(new RSAKeyGenParameterSpec(bitStrength, exponent));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.RSA_GENERAL, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate RSA key pair", e);
            }
    }

    public func generateEd25519KeyPair(): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("EDDSA");
                gen.initialize(new EdDSAParameterSpec("Ed25519"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.Ed25519, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate Ed25519 key pair", e);
            }
    }

    public func generateEd448KeyPair(): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("EDDSA");
                gen.initialize(new EdDSAParameterSpec("Ed448"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.Ed448, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate Ed448 key pair", e);
            }
    }

    public func generateX25519KeyPair(): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("XDH");
                gen.initialize(new XDHParameterSpec("X25519"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.X25519, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate X25519 key pair", e);
            }
    }

    public func generateX448KeyPair(): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("XDH");
                gen.initialize(new XDHParameterSpec("X448"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.X448, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate X448 key pair", e);
            }
    }

    public func generateLegacyEd25519KeyPair(): PGPKeyPair {
    if (version == PublicKeyPacket.VERSION_6)            {
                throw new PGPException("An implementation MUST NOT generate a v6 LegacyEd25519 key pair.") {
    }
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("EDDSA");
                gen.initialize(new EdDSAParameterSpec("Ed25519"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.EDDSA_LEGACY, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate LegacyEd25519 key pair.");
            }
    }

    public func generateLegacyX25519KeyPair(): PGPKeyPair {
    if (version == PublicKeyPacket.VERSION_6)            {
                throw new PGPException("An implementation MUST NOT generate a v6 LegacyX25519 key pair.") {
    }
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("XDH");
                gen.initialize(new XDHParameterSpec("X25519"));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.ECDH, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate LegacyX25519 key pair.", e);
            }
    }

    public func generateECDHKeyPair(curveOID: ASN1ObjectIdentifier): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("ECDH");
                String curveName = ECUtil.getCurveName(curveOID);
                gen.initialize(new ECNamedCurveGenParameterSpec(curveName));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.ECDH, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate ECDH key pair.", e);
            }
    }

    public func generateECDSAKeyPair(curveOID: ASN1ObjectIdentifier): PGPKeyPair {
    try            {
                KeyPairGenerator gen = helper.createKeyPairGenerator("ECDSA");
                String curveName = ECUtil.getCurveName(curveOID);
                gen.initialize(new ECNamedCurveGenParameterSpec(curveName));
                KeyPair keyPair = gen.generateKeyPair();
                return new JcaPGPKeyPair(version, PublicKeyAlgorithmTags.ECDSA, keyPair, creationTime);
            }
    catch (GeneralSecurityException e)            {
                throw new PGPException("Cannot generate ECDSA key pair.", e);
            }
    }

}