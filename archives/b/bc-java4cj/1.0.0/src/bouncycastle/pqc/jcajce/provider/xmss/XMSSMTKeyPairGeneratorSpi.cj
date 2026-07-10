// XMSSMTKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.XMSSMTKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::crypto::xmss::XMSSMTKeyGenerationParameters
use bouncycastle::pqc::crypto::xmss::XMSSMTKeyPairGenerator
use bouncycastle::pqc::crypto::xmss::XMSSMTParameters
use bouncycastle::pqc::crypto::xmss::XMSSMTPrivateKeyParameters
use bouncycastle::pqc::crypto::xmss::XMSSMTPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::XMSSMTParameterSpec
use bouncycastle::pqc::jcajce::spec::XMSSParameterSpec
use std::security

class XMSSMTKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new XMSSMTKeyGenerationParameters(new XMSSMTParameters(10, 20, new SHA512Digest()), random);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: XMSSMTPublicKeyParameters = (pair.getPublic() as XMSSMTPublicKeyParameters)
    let priv: XMSSMTPrivateKeyParameters = (pair.getPrivate() as XMSSMTPrivateKeyParameters)
    return new KeyPair(new BCXMSSMTPublicKey(treeDigest, pub), new BCXMSSMTPrivateKey(treeDigest, priv))
    }

}