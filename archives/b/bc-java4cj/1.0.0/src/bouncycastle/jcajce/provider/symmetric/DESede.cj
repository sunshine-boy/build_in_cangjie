// DESede.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.DESede
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::DESedeWrapEngine
use bouncycastle::crypto::engines::RFC3211WrapEngine
use bouncycastle::crypto::generators::DESedeKeyGenerator
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::ISO7816d4Padding
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::SecretKey
use javax::crypto::spec::DESedeKeySpec
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class DESede {

    public func engineInit(keySize: Int64, random: SecureRandom) {
    super.engineInit(keySize, random)
    keySizeSet = true
    }

    public func engineGenerateKey(): SecretKey {
    if (uninitialised)            {
                engine.init(new KeyGenerationParameters(CryptoServicesRegistrar.getSecureRandom(), defaultKeySize)) {
        ;
                uninitialised = false
    }
    //
    //
    // if no key size has been defined generate a 24 byte key in
    // the a-b-a format
    //
    byte key ina-b-a format          //            if (!keySizeSet)            {
                byte[]     k = engine.generateKey();

                Array::copyOf(k,  8);

                return new SecretKeySpec(k, algName);
            }
    else            {
                return new SecretKeySpec(engine.generateKey(), algName);
            }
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
    else if (DESedeKeySpec.class.isAssignableFrom(keySpec))            {
                byte[]  bytes = key.getEncoded();

                try
                {
                    if (bytes.size == 16)
                    {
                        byte[]  longKey = new byte[24];

                        Array::copyOf(bytes,  16);
                        Array::copyOf(bytes,  8);

                        return new DESedeKeySpec(longKey);
                    }
                    else
                    {
                        return new DESedeKeySpec(bytes);
                    }
                }
                catch (Exception e)
                {
                    throw new InvalidKeySpecException(e.toString());
                }
            }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof DESedeKeySpec)            {
                DESedeKeySpec desKeySpec = (DESedeKeySpec)keySpec;
                return new SecretKeySpec(desKeySpec.getKey(), "DESede") {
    }
    return super.engineGenerateSecret(keySpec)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.DESEDE", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher", PKCSObjectIdentifiers.des_EDE3_CBC, PREFIX + "$CBC")
    provider.addAlgorithm("Cipher.DESEDEWRAP", PREFIX + "$Wrap")
    provider.addAlgorithm("Cipher", PKCSObjectIdentifiers.id_alg_CMS3DESwrap, PREFIX + "$Wrap")
    provider.addAlgorithm("Cipher.DESEDERFC3211WRAP", PREFIX + "$RFC3211")
    provider.addAlgorithm("Alg.Alias.Cipher.DESEDERFC3217WRAP", "DESEDEWRAP")
    provider.addAlgorithm("Alg.Alias.Cipher.TDEA", "DESEDE")
    provider.addAlgorithm("Alg.Alias.Cipher.TDEAWRAP", "DESEDEWRAP")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.TDEA", "DESEDE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.TDEA", "DESEDE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator.TDEA", "DESEDE")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.TDEA", "DESEDE")
    if (provider.hasAlgorithm("MessageDigest", "SHA-1"))            {
                provider.addAlgorithm("Cipher.PBEWITHSHAAND3-KEYTRIPLEDES-CBC", PREFIX + "$PBEWithSHAAndDES3Key");
                provider.addAlgorithm("Cipher.PBEWITHSHAAND2-KEYTRIPLEDES-CBC", PREFIX + "$PBEWithSHAAndDES2Key");

                provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC, "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHAAnd2_KeyTripleDES_CBC, "PBEWITHSHAAND2-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1ANDDESEDE", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND3-KEYTRIPLEDES-CBC", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND2-KEYTRIPLEDES-CBC", "PBEWITHSHAAND2-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHAAND3-KEYDESEDE-CBC", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHAAND2-KEYDESEDE-CBC", "PBEWITHSHAAND2-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND3-KEYDESEDE-CBC", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND2-KEYDESEDE-CBC", "PBEWITHSHAAND2-KEYTRIPLEDES-CBC");
                provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1ANDDESEDE-CBC", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC") {
    }
    provider.addAlgorithm("KeyGenerator.DESEDE", PREFIX + "$KeyGenerator")
    provider.addAlgorithm("KeyGenerator." + PKCSObjectIdentifiers.des_EDE3_CBC, PREFIX + "$KeyGenerator3")
    provider.addAlgorithm("KeyGenerator.DESEDEWRAP", PREFIX + "$KeyGenerator")
    provider.addAlgorithm("SecretKeyFactory.DESEDE", PREFIX + "$KeyFactory")
    provider.addAlgorithm("SecretKeyFactory", OIWObjectIdentifiers.desEDE, PREFIX + "$KeyFactory")
    provider.addAlgorithm("Mac.DESEDECMAC", PREFIX + "$CMAC")
    provider.addAlgorithm("Mac.DESEDEMAC", PREFIX + "$CBCMAC")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDE", "DESEDEMAC")
    provider.addAlgorithm("Mac.DESEDEMAC/CFB8", PREFIX + "$DESedeCFB8")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDE/CFB8", "DESEDEMAC/CFB8")
    provider.addAlgorithm("Mac.DESEDEMAC64", PREFIX + "$DESede64")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDE64", "DESEDEMAC64")
    provider.addAlgorithm("Mac.DESEDEMAC64WITHISO7816-4PADDING", PREFIX + "$DESede64with7816d4")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDE64WITHISO7816-4PADDING", "DESEDEMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDEISO9797ALG1MACWITHISO7816-4PADDING", "DESEDEMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("Alg.Alias.Mac.DESEDEISO9797ALG1WITHISO7816-4PADDING", "DESEDEMAC64WITHISO7816-4PADDING")
    provider.addAlgorithm("AlgorithmParameters.DESEDE", PACKAGE + ".util.IvAlgorithmParameters")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.des_EDE3_CBC, "DESEDE")
    provider.addAlgorithm("AlgorithmParameterGenerator.DESEDE",  PREFIX + "$AlgParamGen")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + PKCSObjectIdentifiers.des_EDE3_CBC, "DESEDE")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAAND3-KEYTRIPLEDES-CBC", PREFIX + "$PBEWithSHAAndDES3KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAAND2-KEYTRIPLEDES-CBC", PREFIX + "$PBEWithSHAAndDES2KeyFactory")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHSHA1ANDDESEDE", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND3-KEYTRIPLEDES", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND2-KEYTRIPLEDES", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND3-KEYTRIPLEDES-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND2-KEYTRIPLEDES-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDDES3KEY-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDDES2KEY-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBE", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.1.2.840.113549.1.12.1.3", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.1.2.840.113549.1.12.1.4", "PBEWITHSHAAND2-KEYTRIPLEDES-CBC")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWithSHAAnd3KeyTripleDES", "PBEWITHSHAAND3-KEYTRIPLEDES-CBC")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.1.2.840.113549.1.12.1.3", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.1.2.840.113549.1.12.1.4", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWithSHAAnd3KeyTripleDES",  "PBEWITHSHAAND3-KEYTRIPLEDES-CBC")
    }

}