// MLKEMKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.MLKEMKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::BasePQCKeyFactorySpi
use bouncycastle::jcajce::spec::MLKEMPrivateKeySpec
use bouncycastle::jcajce::spec::MLKEMPublicKeySpec
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

class MLKEMKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCMLKEMPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded());
            }
            if (MLKEMPrivateKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLKEMPrivateKey mlkemKey = (BCMLKEMPrivateKey)key;
                byte[] seed = mlkemKey.getSeed();
                if (seed != null)
                {
                    return new MLKEMPrivateKeySpec(mlkemKey.getParameterSpec(), seed);
                }
                return new MLKEMPrivateKeySpec(mlkemKey.getParameterSpec(), mlkemKey.getPrivateData(), mlkemKey.getPublicKey().getPublicData());
            }
            if (MLKEMPublicKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLKEMPrivateKey mlkemKey = (BCMLKEMPrivateKey)key;
                return new MLKEMPublicKeySpec(mlkemKey.getParameterSpec(), mlkemKey.getPublicKey().getPublicData()) {
        ;
            }
    }
    else if (key instanceof BCMLKEMPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
            if (MLKEMPublicKeySpec.class.isAssignableFrom(keySpec))
            {
                BCMLKEMPublicKey mlkemKey = (BCMLKEMPublicKey)key;
                return new MLKEMPublicKeySpec(mlkemKey.getParameterSpec(), mlkemKey.getPublicData());
            }
        }
    else        {
            throw new InvalidKeySpecException("Unsupported key type: "
                + key.type + ".");
        }
    throw InvalidKeySpecException("unknown key specification: "            + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if ((key instanceof BCMLKEMPrivateKey || key is BCMLKEMPublicKey)) {
        return key
    }
    throw InvalidKeyException("unsupported key type")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof MLKEMPrivateKeySpec)        {
            MLKEMPrivateKeySpec spec = (MLKEMPrivateKeySpec)keySpec;
            MLKEMPrivateKeyParameters params;
            MLKEMParameters mlkemParameters = Utils.getParameters(spec.getParameterSpec().getName());
            if (spec.isSeed())
            {
                params = new MLKEMPrivateKeyParameters(
                    mlkemParameters, spec.getSeed());
            }
            else
            {
                params = new MLKEMPrivateKeyParameters(mlkemParameters, spec.getPrivateData());
                byte[] publicKeyData = spec.getPublicData();
                if (publicKeyData != null)
                {
                    if (!Arrays.constantTimeAreEqual(publicKeyData, params.getPublicKey()))
                    {
                        throw new InvalidKeySpecException("public key data does not match private key data");
                    }
                }
            }

            return new BCMLKEMPrivateKey(params) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof MLKEMPublicKeySpec)        {
            MLKEMPublicKeySpec spec = (MLKEMPublicKeySpec)keySpec;

            return new BCMLKEMPublicKey(new MLKEMPublicKeyParameters(
                Utils.getParameters(spec.getParameterSpec().getName()),
                spec.getPublicData())) {
    }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCMLKEMPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCMLKEMPublicKey(keyInfo)
    }

}