// RC2.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.RC2
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RC2CBCParameter
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::RC2Engine
use bouncycastle::crypto::engines::RC2WrapEngine
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::util::Arrays
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use std::io
use std::security

class RC2 {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    if (genParamSpec instanceof RC2ParameterSpec)            {
                spec = (RC2ParameterSpec) {
        genParamSpec;
                return
    }
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for RC2 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    var params: AlgorithmParameters
    if (spec == null)            {
                byte[] iv = new byte[8];

                if (random == null)
                {
                    random = CryptoServicesRegistrar.getSecureRandom();
                }

                random.nextBytes(iv);

                try
                {
                    params = createParametersInstance("RC2");
                    params.init(new IvParameterSpec(iv));
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e.getMessage()) {
        ;
                }
    }
    else            {
                try
                {
                    params = createParametersInstance("RC2");
                    params.init(spec);
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e.getMessage());
                }
            }
    return params
    }

    public func engineGetEncoded(): Array<Int8> {
    return Arrays.clone(iv)
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == RC2ParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                if (parameterVersion != -1)
                {
                    if (parameterVersion < 256)
                    {
                        return new RC2ParameterSpec(ekb[parameterVersion], iv);
                    }
                    else
                    {
                        return new RC2ParameterSpec(parameterVersion, iv) {
        ;
                    }
                }
    }
    if (paramSpec == IvParameterSpec.class)            {
                return new IvParameterSpec(iv) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to RC2 parameters object.")
    }

    public func engineToString(): String {
    return "RC2 Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameterGenerator.RC2", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameterGenerator.1.2.840.113549.3.2", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("KeyGenerator.RC2", PREFIX + "$KeyGenerator")
    provider.addAlgorithm("KeyGenerator.1.2.840.113549.3.2", PREFIX + "$KeyGenerator")
    provider.addAlgorithm("AlgorithmParameters.RC2", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters.1.2.840.113549.3.2", PREFIX + "$AlgParams")
    provider.addAlgorithm("Cipher.RC2", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher.RC2WRAP", PREFIX + "$Wrap")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.id_alg_CMSRC2wrap, "RC2WRAP")
    provider.addAlgorithm("Cipher", PKCSObjectIdentifiers.RC2_CBC, PREFIX + "$CBC")
    provider.addAlgorithm("Mac.RC2MAC", PREFIX + "$CBCMAC")
    provider.addAlgorithm("Alg.Alias.Mac.RC2", "RC2MAC")
    provider.addAlgorithm("Mac.RC2MAC/CFB8", PREFIX + "$CFB8MAC")
    provider.addAlgorithm("Alg.Alias.Mac.RC2/CFB8", "RC2MAC/CFB8")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHMD2ANDRC2-CBC", "PBEWITHMD2ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHMD5ANDRC2-CBC", "PBEWITHMD5ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBEWITHSHA1ANDRC2-CBC", "PBEWITHSHA1ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory", PKCSObjectIdentifiers.pbeWithMD2AndRC2_CBC, "PBEWITHMD2ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory", PKCSObjectIdentifiers.pbeWithMD5AndRC2_CBC, "PBEWITHMD5ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory", PKCSObjectIdentifiers.pbeWithSHA1AndRC2_CBC, "PBEWITHSHA1ANDRC2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.1.2.840.113549.1.12.1.5", "PBEWITHSHAAND128BITRC2-CBC")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.1.2.840.113549.1.12.1.6", "PBEWITHSHAAND40BITRC2-CBC")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHMD2ANDRC2", PREFIX + "$PBEWithMD2KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHMD5ANDRC2", PREFIX + "$PBEWithMD5KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHA1ANDRC2", PREFIX + "$PBEWithSHA1KeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAAND128BITRC2-CBC", PREFIX + "$PBEWithSHAAnd128BitKeyFactory")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAAND40BITRC2-CBC", PREFIX + "$PBEWithSHAAnd40BitKeyFactory")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithMD2AndRC2_CBC, "PBEWITHMD2ANDRC2")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithMD5AndRC2_CBC, "PBEWITHMD5ANDRC2")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHA1AndRC2_CBC, "PBEWITHSHA1ANDRC2")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.1.2.840.113549.1.12.1.5", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.1.2.840.113549.1.12.1.6", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWithSHAAnd3KeyTripleDES", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC, "PBEWITHSHAAND128BITRC2-CBC")
    provider.addAlgorithm("Alg.Alias.Cipher", PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC, "PBEWITHSHAAND40BITRC2-CBC")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND128BITRC2-CBC", "PBEWITHSHAAND128BITRC2-CBC")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1AND40BITRC2-CBC", "PBEWITHSHAAND40BITRC2-CBC")
    provider.addAlgorithm("Cipher.PBEWITHSHA1ANDRC2", PREFIX + "$PBEWithSHA1AndRC2")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHAANDRC2-CBC", "PBEWITHSHA1ANDRC2")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHSHA1ANDRC2-CBC", "PBEWITHSHA1ANDRC2")
    provider.addAlgorithm("Cipher.PBEWITHSHAAND128BITRC2-CBC", PREFIX + "$PBEWithSHAAnd128BitRC2")
    provider.addAlgorithm("Cipher.PBEWITHSHAAND40BITRC2-CBC", PREFIX + "$PBEWithSHAAnd40BitRC2")
    provider.addAlgorithm("Cipher.PBEWITHMD5ANDRC2", PREFIX + "$PBEWithMD5AndRC2")
    provider.addAlgorithm("Alg.Alias.Cipher.PBEWITHMD5ANDRC2-CBC", "PBEWITHMD5ANDRC2")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHA1ANDRC2", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDRC2", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHA1ANDRC2-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND40BITRC2-CBC", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAAND128BITRC2-CBC", "PKCS12PBE")
    }

}