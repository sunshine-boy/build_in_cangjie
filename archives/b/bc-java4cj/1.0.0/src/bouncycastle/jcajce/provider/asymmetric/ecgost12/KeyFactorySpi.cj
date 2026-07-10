// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost12.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost12

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::jce::spec::ECPublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(java.security.spec.ECPublicKeySpec.class) && key instanceof ECPublicKey)       {
           ECPublicKey k = (ECPublicKey)key;
           if (k.getParams() != null)
           {
               return new java.security.spec.ECPublicKeySpec(k.getW(), k.getParams());
           }
           else
           {
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new java.security.spec.ECPublicKeySpec(k.getW(), EC5Util.convertSpec(EC5Util.convertCurve(implicitSpec.getCurve(), implicitSpec.getSeed()), implicitSpec)) {
        ;
           }
    }
    else if (spec.isAssignableFrom(java.security.spec.ECPrivateKeySpec.class) && key instanceof ECPrivateKey)       {
           ECPrivateKey k = (ECPrivateKey)key;

           if (k.getParams() != null)
           {
               return new java.security.spec.ECPrivateKeySpec(k.getS(), k.getParams());
           }
           else
           {
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new java.security.spec.ECPrivateKeySpec(k.getS(), EC5Util.convertSpec(EC5Util.convertCurve(implicitSpec.getCurve(), implicitSpec.getSeed()), implicitSpec));
           }
       }
    else if (spec.isAssignableFrom(ECPublicKeySpec.class) && key instanceof ECPublicKey)       {
           ECPublicKey k = (ECPublicKey)key;
           if (k.getParams() != null)
           {
               return new ECPublicKeySpec(EC5Util.convertPoint(k.getParams(), k.getW()), EC5Util.convertSpec(k.getParams()));
           }
           else
           {
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new ECPublicKeySpec(EC5Util.convertPoint(k.getParams(), k.getW()), implicitSpec);
           }
       }
    else if (spec.isAssignableFrom(ECPrivateKeySpec.class) && key instanceof ECPrivateKey)       {
           ECPrivateKey k = (ECPrivateKey)key;

           if (k.getParams() != null)
           {
               return new ECPrivateKeySpec(k.getS(), EC5Util.convertSpec(k.getParams()));
           }
           else
           {
               ECParameterSpec implicitSpec = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();

               return new ECPrivateKeySpec(k.getS(), implicitSpec);
           }
       }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    throw InvalidKeyException("key type unknown")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof ECPrivateKeySpec)        {
            return new BCECGOST3410_2012PrivateKey((ECPrivateKeySpec)keySpec) {
    }
    else if (keySpec instanceof java.security.spec.ECPrivateKeySpec)        {
            return new BCECGOST3410_2012PrivateKey((java.security.spec.ECPrivateKeySpec)keySpec);
        }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof ECPublicKeySpec)        {
            return new BCECGOST3410_2012PublicKey((ECPublicKeySpec)keySpec, BouncyCastleProvider.CONFIGURATION) {
    }
    else if (keySpec instanceof java.security.spec.ECPublicKeySpec)        {
            return new BCECGOST3410_2012PublicKey((java.security.spec.ECPublicKeySpec)keySpec);
        }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (isValid(algOid))        {
            return new BCECGOST3410_2012PrivateKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (isValid(algOid))        {
            return new BCECGOST3410_2012PublicKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func isValid(algOid: ASN1ObjectIdentifier): Bool {
    return algOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256            || algOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512            || algOid == RosstandartObjectIdentifiers.id_tc26_agreement_gost_3410_12_256            || algOid == RosstandartObjectIdentifiers.id_tc26_agreement_gost_3410_12_512
    }

}