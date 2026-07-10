// CAST5.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.CAST5
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::CAST5Engine
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::internal::asn1::misc::CAST5CBCParameters
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::spec::IvParameterSpec
use std::io
use std::security

class CAST5 {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for CAST5 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(8)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("CAST5");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineGetEncoded(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(iv.size)
    Array::copyOf(iv,  iv.size)
    return tmp
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IvParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new IvParameterSpec(iv) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to CAST5 parameters object.")
    }

    public func engineToString(): String {
    return "CAST5 Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.CAST5", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters.1.2.840.113533.7.66.10", "CAST5")
    provider.addAlgorithm("AlgorithmParameterGenerator.CAST5", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator.1.2.840.113533.7.66.10", "CAST5")
    provider.addAlgorithm("Cipher.CAST5", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher", MiscObjectIdentifiers.cast5CBC, PREFIX + "$CBC")
    provider.addAlgorithm("KeyGenerator.CAST5", PREFIX + "$KeyGen")
    provider.addAlgorithm("Alg.Alias.KeyGenerator", MiscObjectIdentifiers.cast5CBC, "CAST5")
    }

}