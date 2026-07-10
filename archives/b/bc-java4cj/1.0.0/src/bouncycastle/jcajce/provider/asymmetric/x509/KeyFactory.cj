// KeyFactory.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.KeyFactory
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jce::provider::BouncyCastleProvider
use std::security

class KeyFactory {

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof PKCS8EncodedKeySpec)        {
            try
            {
                PrivateKeyInfo info = PrivateKeyInfo.getInstance(((PKCS8EncodedKeySpec)keySpec).getEncoded());
                PrivateKey     key = BouncyCastleProvider.getPrivateKey(info);

                if (key != null)
                {
                    return key;
                }

                throw new InvalidKeySpecException("no factory found for OID: " + info.getPrivateKeyAlgorithm().getAlgorithm());
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw new InvalidKeySpecException("Unknown KeySpec type: " + keySpec.type.getName())
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof X509EncodedKeySpec)        {
            try
            {
                SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(((X509EncodedKeySpec)keySpec).getEncoded());
                PublicKey            key = BouncyCastleProvider.getPublicKey(info);

                if (key != null)
                {
                    return key;
                }

                throw new InvalidKeySpecException("no factory found for OID: " + info.getAlgorithm().getAlgorithm());
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw new InvalidKeySpecException("Unknown KeySpec type: " + keySpec.type.getName())
    }

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (keySpec.isAssignableFrom(PKCS8EncodedKeySpec.class) && key.getFormat().equals("PKCS#8"))        {
            return new PKCS8EncodedKeySpec(key.getEncoded()) {
    }
    else if (keySpec.isAssignableFrom(X509EncodedKeySpec.class) && key.getFormat().equals("X.509"))        {
            return new X509EncodedKeySpec(key.getEncoded());
        }
    throw InvalidKeySpecException("not implemented yet " + key + " " + keySpec)
    }

    public func engineTranslateKey(key: Key): Key {
    throw InvalidKeyException("not implemented yet " + key)
    }

}