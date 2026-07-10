// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jce::interfaces::GOST3410PrivateKey
use bouncycastle::jce::interfaces::GOST3410PublicKey
use bouncycastle::jce::spec::GOST3410PrivateKeySpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use bouncycastle::jce::spec::GOST3410PublicKeySpec
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(GOST3410PublicKeySpec.class) && key instanceof GOST3410PublicKey)        {
            GOST3410PublicKey k = (GOST3410PublicKey)key;
            GOST3410PublicKeyParameterSetSpec parameters = k.getParameters().getPublicKeyParameters();

            return new GOST3410PublicKeySpec(k.getY(), parameters.getP(), parameters.getQ(), parameters.getA()) {
    }
    else if (spec.isAssignableFrom(GOST3410PrivateKeySpec.class) && key instanceof GOST3410PrivateKey)        {
            GOST3410PrivateKey k = (GOST3410PrivateKey)key;
            GOST3410PublicKeyParameterSetSpec parameters = k.getParameters().getPublicKeyParameters();

            return new GOST3410PrivateKeySpec(k.getX(), parameters.getP(), parameters.getQ(), parameters.getA());
        }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof GOST3410PublicKey)        {
            return new BCGOST3410PublicKey((GOST3410PublicKey)key) {
    }
    else if (key instanceof GOST3410PrivateKey)        {
            return new BCGOST3410PrivateKey((GOST3410PrivateKey)key);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof GOST3410PrivateKeySpec)        {
            return new BCGOST3410PrivateKey((GOST3410PrivateKeySpec)keySpec) {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof GOST3410PublicKeySpec)        {
            return new BCGOST3410PublicKey((GOST3410PublicKeySpec)keySpec) {
    }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (algOid == CryptoProObjectIdentifiers.gostR3410_94)        {
            return new BCGOST3410PrivateKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (algOid == CryptoProObjectIdentifiers.gostR3410_94)        {
            return new BCGOST3410PublicKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}