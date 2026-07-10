// CMCEKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.cmce.CMCEKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::cmce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::internal::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::BasePQCKeyFactorySpi
use std::collection
use std::io
use std::security

class CMCEKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCCMCEPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded()) {
        ;
            }
    }
    else if (key instanceof BCCMCEPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
        }
    else        {
            throw new InvalidKeySpecException("Unsupported key type: "
                + key.type + ".");
        }
    throw InvalidKeySpecException("unknown key specification: "            + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if ((key instanceof BCCMCEPrivateKey || key is BCCMCEPublicKey)) {
        return key
    }
    throw InvalidKeyException("unsupported key type")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCCMCEPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCCMCEPublicKey(keyInfo)
    }

}