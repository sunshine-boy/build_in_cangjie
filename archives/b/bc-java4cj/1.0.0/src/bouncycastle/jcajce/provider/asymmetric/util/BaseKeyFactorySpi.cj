// BaseKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BaseKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use std::security

class BaseKeyFactorySpi {

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof PKCS8EncodedKeySpec)        {
            try
            {
                return generatePrivate(PrivateKeyInfo.getInstance(((PKCS8EncodedKeySpec)keySpec).getEncoded()));
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException("encoded key spec not recognized: " + e.getMessage()) {
        ;
            }
    }
    else        {
            throw new InvalidKeySpecException("key spec not recognized");
        }
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof X509EncodedKeySpec)        {
            try
            {
                return generatePublic(SubjectPublicKeyInfo.getInstance(((X509EncodedKeySpec)keySpec).getEncoded()));
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException("encoded key spec not recognized: " + e.getMessage()) {
        ;
            }
    }
    else        {
            throw new InvalidKeySpecException("key spec not recognized");
        }
    }

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(PKCS8EncodedKeySpec.class) && key.getFormat().equals("PKCS#8"))        {
            return new PKCS8EncodedKeySpec(key.getEncoded()) {
    }
    else if (spec.isAssignableFrom(X509EncodedKeySpec.class) && key.getFormat().equals("X.509"))        {
            return new X509EncodedKeySpec(key.getEncoded());
        }
    throw InvalidKeySpecException("not implemented yet " + key + " " + spec)
    }

}