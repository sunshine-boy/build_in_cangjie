// UOVKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.uov.UOVKeyFactorySpi
// 模块: bouncycastle::pqc::jcajce::provider::uov

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::jcajce::provider::util::BaseKeyFactorySpi
use std::collection
use std::io
use std::security

class UOVKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCUOVPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded()) {
        ;
            }
    }
    else if (key instanceof BCUOVPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
        }
    else        {
            throw new InvalidKeySpecException("unsupported key type: " + key.type + ".");
        }
    throw InvalidKeySpecException("unknown key specification: " + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if ((key instanceof BCUOVPrivateKey || key is BCUOVPublicKey)) {
        return key
    }
    throw InvalidKeyException("unsupported key type")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCUOVPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCUOVPublicKey(keyInfo)
    }

}