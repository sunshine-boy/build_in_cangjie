// NTRUPlusKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruplus.NTRUPlusKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruplus

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKeyGenerationParameters
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKeyPairGenerator
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusParameters
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusPrivateKeyParameters
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusPublicKeyParameters
use bouncycastle::pqc::jcajce::spec::NTRUPlusParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class NTRUPlusKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof NTRUPlusParameterSpec)        {
            NTRUPlusParameterSpec ntruplusParams = (NTRUPlusParameterSpec)paramSpec;
            return ntruplusParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (ntruplusParameters != null)
            {
                param = new NTRUPlusKeyGenerationParameters(random, ntruplusParameters);
            }
            else
            {
                param = new NTRUPlusKeyGenerationParameters(random, NTRUPlusParameters.ntruplus_kem_768);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: NTRUPlusPublicKeyParameters = (pair.getPublic() as NTRUPlusPublicKeyParameters)
    let priv: NTRUPlusPrivateKeyParameters = (pair.getPrivate() as NTRUPlusPrivateKeyParameters)
    return new KeyPair(new BCNTRUPlusPublicKey(pub), new BCNTRUPlusPrivateKey(priv))
    }

}