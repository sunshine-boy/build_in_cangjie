// LEA.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.LEA
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::engines::LEAEngine
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::macs::GMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CCMBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::GcmSpecUtil
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use bouncycastle::jcajce::spec::AEADParameterSpec
use javax::crypto::spec::IvParameterSpec
use std::collection
use std::io
use std::security

class LEA {

    public func get(): BlockCipher {
    return LEAEngine()
    }

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for LEA parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(16)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("LEA");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "LEA IV"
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
    provider.addAlgorithm("AlgorithmParameters.LEA", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters.LEA-GCM", PREFIX + "$AlgParamsGCM")
    provider.addAlgorithm("AlgorithmParameters.LEA-CCM", PREFIX + "$AlgParamsCCM")
    provider.addAlgorithm("AlgorithmParameterGenerator.LEA", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("AlgorithmParameterGenerator.LEA-GCM", PREFIX + "$AlgParamGenGCM")
    provider.addAlgorithm("AlgorithmParameterGenerator.LEA-CCM", PREFIX + "$AlgParamGenCCM")
    provider.addAttributes("Cipher.LEA", generalLeaAttributes)
    provider.addAlgorithm("Cipher.LEA", PREFIX + "$ECB")
    provider.addAttributes("Cipher.LEA-GCM", generalLeaAttributes)
    provider.addAlgorithm("Cipher.LEA-GCM", PREFIX + "$GCM")
    provider.addAttributes("Cipher.LEA-CCM", generalLeaAttributes)
    provider.addAlgorithm("Cipher.LEA-CCM", PREFIX + "$CCM")
    provider.addAlgorithm("KeyGenerator.LEA", PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator.LEA-GCM", PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator.LEA-CCM", PREFIX + "$KeyGen")
    provider.addAlgorithm("SecretKeyFactory.LEA", PREFIX + "$KeyFactory")
    addCMacAlgorithm(provider, "LEA", PREFIX + "$CMAC", PREFIX + "$KeyGen")
    addGMacAlgorithm(provider, "LEA", PREFIX + "$GMAC", PREFIX + "$KeyGen128")
    addPoly1305Algorithm(provider, "LEA", PREFIX + "$Poly1305", PREFIX + "$Poly1305KeyGen")
    }

}