// JCESecretKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCESecretKeyFactory
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::PBE
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactorySpi
use javax::crypto::spec::DESKeySpec
use javax::crypto::spec::DESedeKeySpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::SecretKeySpec
use std
use std::security

class JCESecretKeyFactory {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof SecretKeySpec)        {
            return (SecretKey) {
        keySpec
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func engineGetKeySpec(key: SecretKey, keySpec: Type): KeySpec {
    if (keySpec == null)        {
            throw new InvalidKeySpecException("keySpec parameter is null") {
    }
    if (key == null)        {
            throw new InvalidKeySpecException("key parameter is null") {
    }
    if (SecretKeySpec.class.isAssignableFrom(keySpec))        {
            return new SecretKeySpec(key.getEncoded(), algName) {
    }
    try        {
            Class[] parameters = { byte[].class };

            Constructor c = keySpec.getConstructor(parameters);
            Object[]    p = new Object[1];

            p[0] = key.getEncoded();

            return (KeySpec)c.newInstance(p);
        }
    catch (Exception e)        {
            throw new InvalidKeySpecException(e.toString());
        }
    }

    public func engineTranslateKey(key: SecretKey): SecretKey {
    if (key == null)        {
            throw new InvalidKeyException("key parameter is null") {
    }
    if (!key.getAlgorithm().equalsIgnoreCase(algName))        {
            throw new InvalidKeyException("Key not of type " + algName + ".") {
    }
    return new SecretKeySpec(key.getEncoded(), algName)
    }

}