// HawkKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.hawk.HawkKeyFactorySpi
// 模块: bouncycastle::pqc::jcajce::provider::hawk

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::jcajce::provider::util::BaseKeyFactorySpi
use std::collection
use std::io
use std::security

class HawkKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCHawkPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded()) {
        ;
            }
    }
    else if (key instanceof BCHawkPublicKey)        {
            if (X509EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new X509EncodedKeySpec(key.getEncoded());
            }
        }
    else        {
            throw new InvalidKeySpecException("Unsupported key type: "
                + key.type + ".");
        }
    throw InvalidKeySpecException("Unknown key specification: "            + keySpec + ".")
    }

    public func engineTranslateKey(key: Key): Key {
    if ((key instanceof BCHawkPrivateKey || key is BCHawkPublicKey)) {
        return key
    }
    throw InvalidKeyException("Unsupported key type")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCHawkPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCHawkPublicKey(keyInfo)
    }

}