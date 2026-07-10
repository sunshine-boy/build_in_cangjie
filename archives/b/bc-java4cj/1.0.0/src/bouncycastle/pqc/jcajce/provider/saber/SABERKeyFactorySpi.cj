// SABERKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.saber.SABERKeyFactorySpi
// 模块: bouncycastle::pqc::jcajce::provider::saber

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use std::io
use std::security

class SABERKeyFactorySpi {

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof PKCS8EncodedKeySpec)        {
            // get the DER-encoded Key according to PKCS#8 from the spec
            byte[] encKey = ((PKCS8EncodedKeySpec)keySpec).getEncoded();

            try
            {
                return generatePrivate(PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(encKey)));
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw new InvalidKeySpecException("Unsupported key specification: "                + keySpec.type + ".")
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof X509EncodedKeySpec)        {
            // get the DER-encoded Key according to X.509 from the spec
            byte[] encKey = ((X509EncodedKeySpec)keySpec).getEncoded();

            // decode the SubjectPublicKeyInfo data structure to the pki object
            try
            {
                return generatePublic(SubjectPublicKeyInfo.getInstance(encKey));
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw InvalidKeySpecException("Unknown key specification: " + keySpec + ".")
    }

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof org.bouncycastle.pqc.jcajce.provider.saber.BCSABERPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded()) {
        ;
            }
    }
    else if (key instanceof org.bouncycastle.pqc.jcajce.provider.saber.BCSABERPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
        }
    else        {
            throw new InvalidKeySpecException("Unsupported key type: "
                    + key.type + ".");
        }
    throw InvalidKeySpecException("Unknown key specification: "                + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof org.bouncycastle.pqc.jcajce.provider.saber.BCSABERPrivateKey || key instanceof org.bouncycastle.pqc.jcajce.provider.saber.BCSABERPublicKey) {
        return key
    }
    throw InvalidKeyException("Unsupported key type")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCSABERPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCSABERPublicKey(keyInfo)
    }

}