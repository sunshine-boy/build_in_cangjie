// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::asymmetric::util::ExtendedInvalidKeySpecException
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHPrivateKeySpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(DHPrivateKeySpec.class) && key instanceof DHPrivateKey)        {
            DHPrivateKey k = (DHPrivateKey)key;

            return new DHPrivateKeySpec(k.getX(), k.getParams().getP(), k.getParams().getG()) {
    }
    else if (spec.isAssignableFrom(DHPublicKeySpec.class) && key instanceof DHPublicKey)        {
            DHPublicKey k = (DHPublicKey)key;

            return new DHPublicKeySpec(k.getY(), k.getParams().getP(), k.getParams().getG());
        }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof DHPublicKey)        {
            return new BCDHPublicKey((DHPublicKey)key) {
    }
    else if (key instanceof DHPrivateKey)        {
            return new BCDHPrivateKey((DHPrivateKey)key);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof DHPrivateKeySpec)        {
            return new BCDHPrivateKey((DHPrivateKeySpec)keySpec) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof DHPublicKeySpec)        {
            try
            {
                return new BCDHPublicKey((DHPublicKeySpec)keySpec);
            }
            catch (IllegalArgumentException e)
            {
                throw new ExtendedInvalidKeySpecException(e.getMessage(), e) {
        ;
            }
    }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (algOid == PKCSObjectIdentifiers.dhKeyAgreement)        {
            return new BCDHPrivateKey(keyInfo) {
    }
    else if (algOid == X9ObjectIdentifiers.dhpublicnumber)        {
            return new BCDHPrivateKey(keyInfo);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (algOid == PKCSObjectIdentifiers.dhKeyAgreement)        {
            return new BCDHPublicKey(keyInfo) {
    }
    else if (algOid == X9ObjectIdentifiers.dhpublicnumber)        {
            return new BCDHPublicKey(keyInfo);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}