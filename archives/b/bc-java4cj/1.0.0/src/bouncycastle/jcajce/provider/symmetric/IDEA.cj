// IDEA.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.IDEA
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::IDEAEngine
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::macs::CFBBlockCipherMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::internal::asn1::misc::IDEACBCPar
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::PBESecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::spec::IvParameterSpec
use std::io
use std::security

class IDEA {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for IDEA parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(8)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("IDEA");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineGetEncoded(): Array<Int8> {
    return engineGetEncoded("ASN.1")
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IvParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new IvParameterSpec(iv) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to IV parameters object.")
    }

    public func engineToString(): String {
    return "IDEA Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameterGenerator.IDEA", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameterGenerator.1.3.6.1.4.1.188.7.1.1.2", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameters.IDEA", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters.1.3.6.1.4.1.188.7.1.1.2", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDIDEA", "PKCS12PBE")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.PBEWITHSHAANDIDEA-CBC", "PKCS12PBE")
    provider.addAlgorithm("Cipher.IDEA", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher", MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC, PREFIX + "$CBC")
    provider.addAlgorithm("Cipher.PBEWITHSHAANDIDEA-CBC", PREFIX + "$PBEWithSHAAndIDEA")
    provider.addAlgorithm("KeyGenerator.IDEA", PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator",  MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC, PREFIX + "$KeyGen")
    provider.addAlgorithm("SecretKeyFactory.PBEWITHSHAANDIDEA-CBC", PREFIX + "$PBEWithSHAAndIDEAKeyGen")
    provider.addAlgorithm("Mac.IDEAMAC", PREFIX + "$Mac")
    provider.addAlgorithm("Alg.Alias.Mac.IDEA", "IDEAMAC")
    provider.addAlgorithm("Mac.IDEAMAC/CFB8", PREFIX + "$CFB8Mac")
    provider.addAlgorithm("Alg.Alias.Mac.IDEA/CFB8", "IDEAMAC/CFB8")
    }

}