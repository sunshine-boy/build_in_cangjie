// SM4.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.SM4
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::RFC3394WrapEngine
use bouncycastle::crypto::engines::RFC5649WrapEngine
use bouncycastle::crypto::engines::SM4Engine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::CCMBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::GcmSpecUtil
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::spec::AEADParameterSpec
use javax::crypto::spec::IvParameterSpec
use std::io
use std::security

class SM4 {

    public func get(): BlockCipher {
    return SM4Engine()
    }

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for SM4 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(16)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("SM4");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "SM4 IV"
    }

    public func engineGetEncoded(): Array<Int8> {
    return gcmParams.getEncoded()
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == AlgorithmParameterSpec.class || GcmSpecUtil.isGcmSpec(paramSpec))            {
                if (GcmSpecUtil.gcmSpecExtractable())
                {
                    return GcmSpecUtil.extractGcmSpec(gcmParams.toASN1Primitive());
                }
                return new AEADParameterSpec(gcmParams.getNonce(), gcmParams.getIcvLen() * 8) {
    }
    if (paramSpec == AEADParameterSpec.class)            {
                return new AEADParameterSpec(gcmParams.getNonce(), gcmParams.getIcvLen() * 8) {
    }
    if (paramSpec == IvParameterSpec.class)            {
                return new IvParameterSpec(gcmParams.getNonce()) {
    }
    throw new InvalidParameterSpecException("AlgorithmParameterSpec not recognized: " + paramSpec.name)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.SM4", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + GMObjectIdentifiers.sms4_cbc, "SM4")
    provider.addAlgorithm("AlgorithmParameterGenerator.SM4", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + GMObjectIdentifiers.sms4_cbc, "SM4")
    provider.addAlgorithm("Cipher.SM4", PREFIX + "$ECB")
    provider.addAlgorithm("Cipher.SM4-GCM", PREFIX + "$GCM")
    provider.addAlgorithm("Alg.Alias.Cipher", GMObjectIdentifiers.sms4_gcm, "SM4-GCM")
    provider.addAlgorithm("AlgorithmParameters.SM4-GCM", PREFIX + "$AlgParamsGCM")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + GMObjectIdentifiers.sms4_gcm, "SM4-GCM")
    provider.addAlgorithm("AlgorithmParameterGenerator.SM4-GCM", PREFIX + "$AlgParamGenGCM")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + GMObjectIdentifiers.sms4_gcm, "SM4-GCM")
    provider.addAlgorithm("Cipher.SM4-CCM", PREFIX + "$CCM")
    provider.addAlgorithm("Alg.Alias.Cipher", GMObjectIdentifiers.sms4_ccm, "SM4-CCM")
    provider.addAlgorithm("AlgorithmParameters.SM4-CCM", PREFIX + "$AlgParamsCCM")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + GMObjectIdentifiers.sms4_ccm, "SM4-CCM")
    provider.addAlgorithm("AlgorithmParameterGenerator.SM4-CCM", PREFIX + "$AlgParamGenCCM")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + GMObjectIdentifiers.sms4_ccm, "SM4-CCM")
    provider.addAlgorithm("KeyGenerator.SM4", PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator", GMObjectIdentifiers.sms4_gcm, PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator", GMObjectIdentifiers.sms4_ccm, PREFIX + "$KeyGen")
    addCMacAlgorithm(provider, "SM4", PREFIX + "$CMAC", PREFIX + "$KeyGen")
    addGMacAlgorithm(provider, "SM4", PREFIX + "$GMAC", PREFIX + "$KeyGen")
    addPoly1305Algorithm(provider, "SM4", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    provider.addAlgorithm("Cipher.SM4WRAP", PREFIX + "$Wrap")
    provider.addAlgorithm("Cipher.SM4WRAPPAD", PREFIX + "$WrapPad")
    provider.addAlgorithm("Cipher", GMObjectIdentifiers.sms4_wrap, PREFIX + "$Wrap")
    provider.addAlgorithm("Cipher", GMObjectIdentifiers.sms4_wrap_pad, PREFIX + "$WrapPad")
    }

}