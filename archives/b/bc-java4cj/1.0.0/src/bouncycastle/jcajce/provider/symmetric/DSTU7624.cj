// DSTU7624.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.DSTU7624
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ua::UAObjectIdentifiers
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::DSTU7624Engine
use bouncycastle::crypto::engines::DSTU7624WrapEngine
use bouncycastle::crypto::macs::KGMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::KCCMBlockCipher
use bouncycastle::crypto::modes::KCTRBlockCipher
use bouncycastle::crypto::modes::KGCMBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::symmetric::util::BlockCipherProvider
use bouncycastle::jcajce::provider::symmetric::util::IvAlgorithmParameters
use javax::crypto::spec::IvParameterSpec
use std::security

class DSTU7624 {

    public func get(): BlockCipher {
    return DSTU7624Engine(128)
    }

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    throw InvalidAlgorithmParameterException("No supported AlgorithmParameterSpec for DSTU7624 parameter generation.")
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let iv: Array<Int8> = Array<Int8>(ivLength)
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("DSTU7624");
                params.init(new IvParameterSpec(iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineToString(): String {
    return "DSTU7624 IV"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.DSTU7624", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters", UAObjectIdentifiers.dstu7624cbc_128, PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters",  UAObjectIdentifiers.dstu7624cbc_256, PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameters",  UAObjectIdentifiers.dstu7624cbc_512, PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameterGenerator.DSTU7624", PREFIX + "$AlgParamGen128")
    provider.addAlgorithm("AlgorithmParameterGenerator", UAObjectIdentifiers.dstu7624cbc_128, PREFIX + "$AlgParamGen128")
    provider.addAlgorithm("AlgorithmParameterGenerator", UAObjectIdentifiers.dstu7624cbc_256, PREFIX + "$AlgParamGen256")
    provider.addAlgorithm("AlgorithmParameterGenerator", UAObjectIdentifiers.dstu7624cbc_512, PREFIX + "$AlgParamGen512")
    provider.addAlgorithm("Cipher.DSTU7624", PREFIX + "$ECB_128")
    provider.addAlgorithm("Cipher.DSTU7624-128", PREFIX + "$ECB_128")
    provider.addAlgorithm("Cipher.DSTU7624-256", PREFIX + "$ECB_256")
    provider.addAlgorithm("Cipher.DSTU7624-512", PREFIX + "$ECB_512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ecb_128, PREFIX + "$ECB128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ecb_256, PREFIX + "$ECB256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ecb_512, PREFIX + "$ECB512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cbc_128, PREFIX + "$CBC128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cbc_256, PREFIX + "$CBC256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cbc_512, PREFIX + "$CBC512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ofb_128, PREFIX + "$OFB128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ofb_256, PREFIX + "$OFB256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ofb_512, PREFIX + "$OFB512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cfb_128, PREFIX + "$CFB128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cfb_256, PREFIX + "$CFB256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624cfb_512, PREFIX + "$CFB512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ctr_128, PREFIX + "$CTR128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ctr_256, PREFIX + "$CTR256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ctr_512, PREFIX + "$CTR512")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ccm_128, PREFIX + "$CCM128")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ccm_256, PREFIX + "$CCM256")
    provider.addAlgorithm("Cipher", UAObjectIdentifiers.dstu7624ccm_512, PREFIX + "$CCM512")
    provider.addAlgorithm("Cipher.DSTU7624KW", PREFIX + "$Wrap")
    provider.addAlgorithm("Alg.Alias.Cipher.DSTU7624WRAP", "DSTU7624KW")
    provider.addAlgorithm("Cipher.DSTU7624-128KW", PREFIX + "$Wrap128")
    provider.addAlgorithm("Alg.Alias.Cipher." + UAObjectIdentifiers.dstu7624kw_128.getId(), "DSTU7624-128KW")
    provider.addAlgorithm("Alg.Alias.Cipher.DSTU7624-128WRAP", "DSTU7624-128KW")
    provider.addAlgorithm("Cipher.DSTU7624-256KW", PREFIX + "$Wrap256")
    provider.addAlgorithm("Alg.Alias.Cipher." + UAObjectIdentifiers.dstu7624kw_256.getId(), "DSTU7624-256KW")
    provider.addAlgorithm("Alg.Alias.Cipher.DSTU7624-256WRAP", "DSTU7624-256KW")
    provider.addAlgorithm("Cipher.DSTU7624-512KW", PREFIX + "$Wrap512")
    provider.addAlgorithm("Alg.Alias.Cipher." + UAObjectIdentifiers.dstu7624kw_512.getId(), "DSTU7624-512KW")
    provider.addAlgorithm("Alg.Alias.Cipher.DSTU7624-512WRAP", "DSTU7624-512KW")
    provider.addAlgorithm("Mac.DSTU7624GMAC", PREFIX + "$GMAC")
    provider.addAlgorithm("Mac.DSTU7624-128GMAC", PREFIX + "$GMAC128")
    provider.addAlgorithm("Alg.Alias.Mac." + UAObjectIdentifiers.dstu7624gmac_128.getId(), "DSTU7624-128GMAC")
    provider.addAlgorithm("Mac.DSTU7624-256GMAC", PREFIX + "$GMAC256")
    provider.addAlgorithm("Alg.Alias.Mac." + UAObjectIdentifiers.dstu7624gmac_256.getId(), "DSTU7624-256GMAC")
    provider.addAlgorithm("Mac.DSTU7624-512GMAC", PREFIX + "$GMAC512")
    provider.addAlgorithm("Alg.Alias.Mac." + UAObjectIdentifiers.dstu7624gmac_512.getId(), "DSTU7624-512GMAC")
    provider.addAlgorithm("KeyGenerator.DSTU7624", PREFIX + "$KeyGen")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624kw_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624kw_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624kw_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ecb_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ecb_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ecb_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cbc_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cbc_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cbc_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ofb_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ofb_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ofb_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cfb_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cfb_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624cfb_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ctr_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ctr_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ctr_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ccm_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ccm_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624ccm_512, PREFIX + "$KeyGen512")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624gmac_128, PREFIX + "$KeyGen128")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624gmac_256, PREFIX + "$KeyGen256")
    provider.addAlgorithm("KeyGenerator", UAObjectIdentifiers.dstu7624gmac_512, PREFIX + "$KeyGen512")
    }

}