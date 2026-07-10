// DES.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.DES
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::PasswordConverter
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::RFC3211WrapEngine
use bouncycastle::crypto::generators::DESKeyGenerator
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::macs::ISO9797Alg3Mac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::ISO7816d4Padding
use bouncycastle::crypto::params::DESParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::PBKDF1Key
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::symmetric::util::PBE
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::SecretKey
use javax::crypto::spec::DESKeySpec
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::SecretKeySpec
use std::security

class DES {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for DES parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(8)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("DES");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineGenerateKey(): SecretKey {
    if (uninitialised)            {
                engine.init(new KeyGenerationParameters(CryptoServicesRegistrar.getSecureRandom(), defaultKeySize)) {
        ;
                uninitialised = false
    }
    return new SecretKeySpec(engine.generateKey(), algName)
    }

    public func engineGetKeySpec(key: SecretKey, keySpec: Type): KeySpec {
    if (keySpec == null)            {
                throw new InvalidKeySpecException("keySpec parameter is null") {
    }
    if (key == null)            {
                throw new InvalidKeySpecException("key parameter is null") {
    }
    if (SecretKeySpec.class.isAssignableFrom(keySpec))            {
                return new SecretKeySpec(key.getEncoded(), algName) {
    }
    else if (DESKeySpec.class.isAssignableFrom(keySpec))            {
                byte[]  bytes = key.getEncoded();

                try
                {
                    return new DESKeySpec(bytes);
                }
                catch (Exception e)
                {
                    throw new InvalidKeySpecException(e.toString());
                }
            }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof DESKeySpec)            {
                DESKeySpec desKeySpec = (DESKeySpec)keySpec;
                return new SecretKeySpec(desKeySpec.getKey(), "DES") {
    }
    return super.engineGenerateSecret(keySpec)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.DES", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher", OIWObjectIdentifiers.desCBC, PREFIX + "$CBC")
    addAlias(provider, OIWObjectIdentifiers.desCBC, "DES")
    provider.addAlgorithm("Cipher.DESRFC3211WRAP", PREFIX + "$RFC3211")
    provider.addAlgorithm("KeyGenerator.DES", PREFIX + "$KeyGenerator")
    provider.addAlgorithm("SecretKeyFactory.DES", PREFIX + "$KeyFactory")
    provider.addAlgorithm("Mac.DESCMAC", PREFIX + "$CMAC")
    provider.addAlgorithm("Mac.DESMAC", PREFIX + "$CBCMAC")
    provider.addAlgorithm("Alg.Alias.Mac.DES", "DESMAC")
    provider.addAlgorithm("Mac.DESMAC/CFB8", PREFIX + "$DESCFB8")
    provider.addAlgorithm("Alg.Alias.Mac.DES/CFB8", "DESMAC/CFB8")
    provider.addAlgorithm("Mac.DESMAC64", PREFIX + "$DES64")
    provider.addAlgorithm("Alg.Alias.Mac.DES64", "DESMAC64")
    provider.addAlgorithm("Mac.DESMAC64WITHISO7816-4PADDING", PREFIX + "$DES64with7816d4")
    provider.addAlgorithm("Alg.Alias.Mac.DES64WITHISO7816-4PADDING", "DESMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("Alg.Alias.Mac.DESISO9797ALG1MACWITHISO7816-4PADDING", "DESMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("Alg.Alias.Mac.DESISO9797ALG1WITHISO7816-4PADDING", "DESMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("Mac.DESWITHISO9797", PREFIX + "$DES9797Alg3")
    provider.addAlgorithm("Alg.Alias.Mac.DESISO9797MAC", "DESWITHISO9797")
    provider.addAlgorithm("Mac.ISO9797ALG3MAC", PREFIX + "$DES9797Alg3")
    provider.addAlgorithm("Alg.Alias.Mac.ISO9797ALG3", "ISO9797ALG3MAC")
    provider.addAlgorithm("Mac.ISO9797ALG3WITHISO7816-4PADDING", PREFIX + "$DES9797Alg3with7816d4")
    provider.addAlgorithm("Alg.Alias.Mac.ISO9797ALG3MACWITHISO7816-4PADDING", "ISO9797ALG3WITHISO7816-4PADDING")
    provider.addAlgorithm("AlgorithmParameters.DES", PACKAGE + ".util.IvAlgorithmParameters")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters", OIWObjectIdentifiers.desCBC, "DES")
    provider.addAlgorithm("AlgorithmParameterGenerator.DES",  PREFIX + "$AlgParamGen")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + OIWObjectIdentifiers.desCBC, "DES")
    provider.addAlgorithm("Cipher.PBEWITHMD2ANDDES", PREFIX + "$PBEWithMD2")
    provider.addAlgorithm("Cipher.PBEWITHMD5ANDDES", PREFIX + "$PBEWithMD5")
    provider.addAlgorithm("Cipher.PBEWITHSHA1ANDDES", PREFIX + "$PBEWithSHA1")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithMD2AndDES_CBC, "PBEWITHMD2ANDDES")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC, "PBEWITHMD5ANDDES")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, "PBEWITHSHA1ANDDES")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHMD2ANDDES-CBC", "PBEWITHMD2ANDDES")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHMD5ANDDES-CBC", "PBEWITHMD5ANDDES")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1ANDDES-CBC", "PBEWITHSHA1ANDDES")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHMD2ANDDES", PREFIX + "$PBEWithMD2KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHMD5ANDDES", PREFIX + "$PBEWithMD5KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHA1ANDDES", PREFIX + "$PBEWithSHA1KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHMD2ANDDES-CBC", "PBEWITHMD2ANDDES")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHMD5ANDDES-CBC", "PBEWITHMD5ANDDES")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHSHA1ANDDES-CBC", "PBEWITHSHA1ANDDES")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.pbeWithMD2AndDES_CBC, "PBEWITHMD2ANDDES")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC, "PBEWITHMD5ANDDES")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, "PBEWITHSHA1ANDDES")
    }

    public func addAlias(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String) {
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + oid.getId(), name)
    provider.addAlgorithm("Alg.Alias.KeyFactory." + oid.getId(), name)
    }

}