// SLHDSAKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.slhdsa.SLHDSAKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::slhdsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::jcajce::provider::util::BaseKeyFactorySpi
use std::collection
use std::io
use std::security

class SLHDSAKeyFactorySpi {

    public func engineGetKeySpec(key: Key, keySpec: Type): KeySpec {
    if (key instanceof BCSLHDSAPrivateKey)        {
            if (PKCS8EncodedKeySpec.class.isAssignableFrom(keySpec))
            {
                return new PKCS8EncodedKeySpec(key.getEncoded()) {
        ;
            }
    }
    else if (key instanceof BCSLHDSAPublicKey)        {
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
    if ((key instanceof BCSLHDSAPrivateKey || key is BCSLHDSAPublicKey)) {
        return key
    }
    throw InvalidKeyException("Unsupported key type")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    return BCSLHDSAPrivateKey(keyInfo)
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    return BCSLHDSAPublicKey(keyInfo)
    }

}