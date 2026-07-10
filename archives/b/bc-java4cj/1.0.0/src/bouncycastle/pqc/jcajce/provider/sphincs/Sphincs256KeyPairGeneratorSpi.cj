// Sphincs256KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincs.Sphincs256KeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::sphincs

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::pqc::crypto::sphincs::SPHINCS256KeyGenerationParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCS256KeyPairGenerator
use bouncycastle::pqc::crypto::sphincs::SPHINCSPrivateKeyParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::SPHINCS256KeyGenParameterSpec
use std::security

class Sphincs256KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new SPHINCS256KeyGenerationParameters(random, new SHA512tDigest(256));

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SPHINCSPublicKeyParameters = (pair.getPublic() as SPHINCSPublicKeyParameters)
    let priv: SPHINCSPrivateKeyParameters = (pair.getPrivate() as SPHINCSPrivateKeyParameters)
    return new KeyPair(new BCSphincs256PublicKey(treeDigest, pub), new BCSphincs256PrivateKey(treeDigest, priv))
    }

}