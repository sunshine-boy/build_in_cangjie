// MLDSAKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mldsa.MLDSAKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mldsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::BasePQCKeyFactorySpi
use bouncycastle::jcajce::spec::MLDSAPrivateKeySpec
use bouncycastle::jcajce::spec::MLDSAPublicKeySpec
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

class MLDSAKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCMLDSAPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded());
            }
            if (MLDSAPrivateKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLDSAPrivateKey mldsaKey = (BCMLDSAPrivateKey)key;
                byte[] seed = mldsaKey.getSeed();
                if (seed != null)
                {
                    return new MLDSAPrivateKeySpec(mldsaKey.getParameterSpec(), seed);
                }
                return new MLDSAPrivateKeySpec(mldsaKey.getParameterSpec(), mldsaKey.getPrivateData(), mldsaKey.getPublicKey().getPublicData());
            }
            if (MLDSAPublicKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLDSAPrivateKey mldsaKey = (BCMLDSAPrivateKey)key;
                return new MLDSAPublicKeySpec(mldsaKey.getParameterSpec(), mldsaKey.getPublicKey().getPublicData()) {
        ;
            }
    }
    else if (key instanceof BCMLDSAPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
            if (MLDSAPublicKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLDSAPublicKey mldsaKey = (BCMLDSAPublicKey)key;
                return new MLDSAPublicKeySpec(mldsaKey.getParameterSpec(), mldsaKey.getPublicData());
            }
        }
    else        {
            throw new InvalidKeySpecException("unsupported key type: "
                + key.type + ".");
        }
    throw InvalidKeySpecException("unknown key specification: "            + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if ((key instanceof BCMLDSAPrivateKey || key is BCMLDSAPublicKey)) {
        return key
    }
    throw InvalidKeyException("unsupported key type")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof MLDSAPrivateKeySpec)        {
            MLDSAPrivateKeySpec spec = (MLDSAPrivateKeySpec)keySpec;
            MLDSAPrivateKeyParameters params;
            MLDSAParameters mldsaParameters = Utils.getParameters(spec.getParameterSpec().getName());
            if (spec.isSeed())
            {
                params = new MLDSAPrivateKeyParameters(
                    mldsaParameters, spec.getSeed());
            }
            else
            {
                params = new MLDSAPrivateKeyParameters(
                    mldsaParameters, spec.getPrivateData(), null);
                byte[] publicData = spec.getPublicData();
                if (publicData != null)
                {
                    if (!Arrays.constantTimeAreEqual(publicData, params.getPublicKey()))
                    {
                        throw new InvalidKeySpecException("public key data does not match private key data");
                    }
                }
            }

            return new BCMLDSAPrivateKey(params) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof MLDSAPublicKeySpec)        {
            MLDSAPublicKeySpec spec = (MLDSAPublicKeySpec)keySpec;

            return new BCMLDSAPublicKey(new MLDSAPublicKeyParameters(
                Utils.getParameters(spec.getParameterSpec().getName()),
                spec.getPublicData())) {
    }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let key: BCMLDSAPrivateKey = BCMLDSAPrivateKey(keyInfo)
    if (!isHashOnly || (key.getAlgorithm().indexOf("WITH") > 0)) {
        return key
    }
    // keyfactory for hash-only, convert key to hash-only.
    ash-only.        MLDSAPrivateKeyParameters kParams = key.getKeyParams()
    var mldsaParameters: MLDSAParameters? = null
    if (kParams.getParameters().equals(MLDSAParameters.ml_dsa_44)) {
        mldsaParameters = MLDSAParameters.ml_dsa_44_with_sha512
    }
    else if (kParams.getParameters().equals(MLDSAParameters.ml_dsa_65))        {
            mldsaParameters = MLDSAParameters.ml_dsa_65_with_sha512;
        }
    else if (kParams.getParameters().equals(MLDSAParameters.ml_dsa_87))        {
            mldsaParameters = MLDSAParameters.ml_dsa_87_with_sha512;
        }
    else        {
            throw new IllegalStateException("unknown ML-DSA parameters");
        }
    let hkParams: MLDSAPrivateKeyParameters = new MLDSAPrivateKeyParameters(            mldsaParameters, kParams.getRho(), kParams.getK(), kParams.getTr(), kParams.getS1(), kParams.getS2(), kParams.getT0(), kParams.getT1(), kParams.getSeed())
    return BCMLDSAPrivateKey(hkParams)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCMLDSAPublicKey(keyInfo)
    }

}