// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jce::interfaces::ElGamalPrivateKey
use bouncycastle::jce::interfaces::ElGamalPublicKey
use bouncycastle::jce::spec::ElGamalPrivateKeySpec
use bouncycastle::jce::spec::ElGamalPublicKeySpec
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHPrivateKeySpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof ElGamalPrivateKeySpec)        {
            return new BCElGamalPrivateKey((ElGamalPrivateKeySpec)keySpec) {
    }
    else if (keySpec instanceof DHPrivateKeySpec)        {
            return new BCElGamalPrivateKey((DHPrivateKeySpec)keySpec);
        }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof ElGamalPublicKeySpec)        {
            return new BCElGamalPublicKey((ElGamalPublicKeySpec)keySpec) {
    }
    else if (keySpec instanceof DHPublicKeySpec)        {
            return new BCElGamalPublicKey((DHPublicKeySpec)keySpec);
        }
    return super.engineGeneratePublic(keySpec)
    }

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
            return new BCElGamalPublicKey((DHPublicKey)key) {
    }
    else if (key instanceof DHPrivateKey)        {
            return new BCElGamalPrivateKey((DHPrivateKey)key);
        }
    else if (key instanceof ElGamalPublicKey)        {
            return new BCElGamalPublicKey((ElGamalPublicKey)key);
        }
    else if (key instanceof ElGamalPrivateKey)        {
            return new BCElGamalPrivateKey((ElGamalPrivateKey)key);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func generatePrivate(info: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = info.getPrivateKeyAlgorithm().getAlgorithm()
    if (algOid == PKCSObjectIdentifiers.dhKeyAgreement)        {
            return new BCElGamalPrivateKey(info) {
    }
    else if (algOid == X9ObjectIdentifiers.dhpublicnumber)        {
            return new BCElGamalPrivateKey(info);
        }
    else if (algOid == OIWObjectIdentifiers.elGamalAlgorithm)        {
            return new BCElGamalPrivateKey(info);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(info: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = info.getAlgorithm().getAlgorithm()
    if (algOid == PKCSObjectIdentifiers.dhKeyAgreement)        {
            return new BCElGamalPublicKey(info) {
    }
    else if (algOid == X9ObjectIdentifiers.dhpublicnumber)        {
            return new BCElGamalPublicKey(info);
        }
    else if (algOid == OIWObjectIdentifiers.elGamalAlgorithm)        {
            return new BCElGamalPublicKey(info);
        }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}