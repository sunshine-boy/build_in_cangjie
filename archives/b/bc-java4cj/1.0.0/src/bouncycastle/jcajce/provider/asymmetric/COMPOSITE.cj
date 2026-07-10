// COMPOSITE.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.COMPOSITE
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::compositekem::CompositeIndex
use bouncycastle::jcajce::provider::asymmetric::compositesignatures::KeyFactorySpi
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::jce::provider::BouncyCastleProvider
use std::collection
use std::io
use std::security

class COMPOSITE {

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
    if (CompositeIndex.isCompositeKEMOID(keyInfo.getPrivateKeyAlgorithm().getAlgorithm()))            {
                return compositeKemConverter.generatePrivate(keyInfo) {
    }
    else            {
                return baseConverter.generatePrivate(keyInfo);
            }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    if (CompositeIndex.isCompositeKEMOID(keyInfo.getAlgorithm().getAlgorithm()))            {
                return compositeKemConverter.generatePublic(keyInfo) {
    }
    else            {
                return baseConverter.generatePublic(keyInfo);
            }
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.COMPOSITE", PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory." + MiscObjectIdentifiers.id_alg_composite, PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory.OID." + MiscObjectIdentifiers.id_alg_composite, PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory." + MiscObjectIdentifiers.id_composite_key, PREFIX + "$KeyFactory")
    provider.addAlgorithm("KeyFactory.OID." + MiscObjectIdentifiers.id_composite_key, PREFIX + "$KeyFactory")
    baseConverter = new KeyFactorySpi(new ProviderJcaJceHelper((BouncyCastleProvider)provider))
    compositeKemConverter = new org.bouncycastle.jcajce.provider.asymmetric.compositekem.KeyFactorySpi(new ProviderJcaJceHelper((BouncyCastleProvider)provider))
    provider.addKeyInfoConverter(MiscObjectIdentifiers.id_alg_composite, baseConverter)
    provider.addKeyInfoConverter(MiscObjectIdentifiers.id_composite_key, baseConverter)
    }

}