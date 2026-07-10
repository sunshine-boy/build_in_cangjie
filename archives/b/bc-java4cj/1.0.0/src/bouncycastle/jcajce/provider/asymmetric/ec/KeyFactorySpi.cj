// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::jce::spec::ECPublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof ECPublicKey)        {
            return new BCECPublicKey((ECPublicKey)key, configuration) {
    }
    else if (key instanceof ECPrivateKey)        {
            return new BCECPrivateKey((ECPrivateKey)key, configuration);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(org.bouncycastle.jce.spec.ECPublicKeySpec.class) && key instanceof ECPublicKey)       {
           ECPublicKey k = (ECPublicKey)key;
           if (k.getParams() != null)
           {
               return new org.bouncycastle.jce.spec.ECPublicKeySpec(k.getQ(), k.getParameters());
           }
           else
           {
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new org.bouncycastle.jce.spec.ECPublicKeySpec(k.getQ(), implicitSpec) {
        ;
           }
    }
    else if (spec.isAssignableFrom(org.bouncycastle.jce.spec.ECPrivateKeySpec.class) && key instanceof ECPrivateKey)       {
           ECPrivateKey k = (ECPrivateKey)key;

           if (k.getParams() != null)
           {
               return new org.bouncycastle.jce.spec.ECPrivateKeySpec(k.getD(), k.getParameters());
           }
           else
           {
               ECParameterSpec implicitSpec = configuration.getEcImplicitlyCa();

               return new org.bouncycastle.jce.spec.ECPrivateKeySpec(k.getD(), implicitSpec);
           }
       }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof ECPrivateKeySpec)        {
            return new BCECPrivateKey(algorithm, (ECPrivateKeySpec)keySpec, configuration) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    try        {
            if (keySpec instanceof ECPublicKeySpec)
            {
                return new BCECPublicKey(algorithm, (ECPublicKeySpec)keySpec, configuration);
            }
        }
    catch (Exception e)        {
            throw new InvalidKeySpecException("invalid KeySpec: " + e.getMessage());
        }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (algOid == X9ObjectIdentifiers.id_ecPublicKey)        {
            return new BCECPrivateKey(algorithm, keyInfo, configuration) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (algOid == X9ObjectIdentifiers.id_ecPublicKey)        {
            return new BCECPublicKey(algorithm, keyInfo, configuration) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}