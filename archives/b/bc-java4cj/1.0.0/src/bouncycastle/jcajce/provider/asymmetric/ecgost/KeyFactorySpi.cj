// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::jce::spec::ECPublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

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
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new org.bouncycastle.jce.spec.ECPrivateKeySpec(k.getD(), implicitSpec);
           }
       }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    throw InvalidKeyException("key type unknown")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof ECPrivateKeySpec)        {
            return new BCECGOST3410PrivateKey((ECPrivateKeySpec)keySpec) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof ECPublicKeySpec)        {
            return new BCECGOST3410PublicKey((ECPublicKeySpec)keySpec, BouncyCastleProvider.CONFIGURATION) {
    }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (algOid == CryptoProObjectIdentifiers.gostR3410_2001)        {
            return new BCECGOST3410PrivateKey(keyInfo) {
    }
    else if (algOid == CryptoProObjectIdentifiers.gostR3410_2001DH)        {
            return new BCECGOST3410PrivateKey(keyInfo);
        }
    else if (algOid == CryptoProObjectIdentifiers.gostR3410_2001_CryptoPro_ESDH)        {
            return new BCECGOST3410PrivateKey(keyInfo);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (algOid == CryptoProObjectIdentifiers.gostR3410_2001)        {
            return new BCECGOST3410PublicKey(keyInfo) {
    }
    else if (algOid == CryptoProObjectIdentifiers.gostR3410_2001DH)        {
            return new BCECGOST3410PublicKey(keyInfo);
        }
    else if (algOid == CryptoProObjectIdentifiers.gostR3410_2001_CryptoPro_ESDH)        {
            return new BCECGOST3410PublicKey(keyInfo);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}