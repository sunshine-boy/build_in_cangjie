// XMSSKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.XMSSKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::crypto::xmss::XMSSKeyGenerationParameters
use bouncycastle::pqc::crypto::xmss::XMSSKeyPairGenerator
use bouncycastle::pqc::crypto::xmss::XMSSParameters
use bouncycastle::pqc::crypto::xmss::XMSSPrivateKeyParameters
use bouncycastle::pqc::crypto::xmss::XMSSPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::XMSSParameterSpec
use std::security

class XMSSKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new XMSSKeyGenerationParameters(new XMSSParameters(10, new SHA512Digest()), random);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: XMSSPublicKeyParameters = (pair.getPublic() as XMSSPublicKeyParameters)
    let priv: XMSSPrivateKeyParameters = (pair.getPrivate() as XMSSPrivateKeyParameters)
    return new KeyPair(new BCXMSSPublicKey(treeDigest, pub), new BCXMSSPrivateKey(treeDigest, priv))
    }

}