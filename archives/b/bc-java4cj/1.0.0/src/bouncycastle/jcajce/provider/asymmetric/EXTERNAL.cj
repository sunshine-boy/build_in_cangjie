// EXTERNAL.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.EXTERNAL
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bc::ExternalValue
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::ExternalPublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use std::collection
use std::io
use std::security

class EXTERNAL {

    public func engineTranslateKey(key: Key): Key {
    try            {
                if (key instanceof PrivateKey)
                {
                    return generatePrivate(PrivateKeyInfo.getInstance(key.getEncoded()));
                }
                else if (key instanceof PublicKey)
                {
                    return generatePublic(SubjectPublicKeyInfo.getInstance(key.getEncoded()));
                }
            }
    catch (IOException e)            {
                throw new InvalidKeyException("key could not be parsed: " + e.getMessage());
            }
    throw InvalidKeyException("key not recognized")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return baseConverter.generatePrivate(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return baseConverter.generatePublic(keyInfo)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.EXTERNAL", PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory." + BCObjectIdentifiers.external_value, PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory.OID." + BCObjectIdentifiers.external_value, PREFIX + "$KeyFactory")
    baseConverter = new ExternalKeyInfoConverter(provider)
    provider.addKeyInfoConverter(BCObjectIdentifiers.external_value, baseConverter)
    }

}