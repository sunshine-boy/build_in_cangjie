// KeyAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.newhope.KeyAgreementSpi
// 模块: bouncycastle::pqc::jcajce::provider::newhope

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::pqc::crypto::ExchangePair
use bouncycastle::pqc::crypto::newhope::NHAgreement
use bouncycastle::pqc::crypto::newhope::NHExchangePairGenerator
use bouncycastle::pqc::crypto::newhope::NHPublicKeyParameters
use bouncycastle::util::Arrays
use javax::crypto::ShortBufferException
use std::security

class KeyAgreementSpi {

    public func engineInit(key: Key, secureRandom: SecureRandom) {
    if (key != null)        {
            agreement = new NHAgreement();

            agreement.init(((BCNHPrivateKey)key).getKeyParams()) {
    }
    else        {
            exchangePairGenerator = new NHExchangePairGenerator(secureRandom);
        }
    }

    public func doInitFromKey(key: Key, algorithmParameterSpec: AlgorithmParameterSpec, secureRandom: SecureRandom) {
    throw InvalidAlgorithmParameterException("NewHope does not require parameters")
    }

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (!lastPhase)        {
            throw new IllegalStateException("NewHope can only be between two parties.") {
    }
    otherPartyKey = (BCNHPublicKey)key
    if (exchangePairGenerator != null)        {
            ExchangePair exchPair = exchangePairGenerator.generateExchange((AsymmetricKeyParameter)otherPartyKey.getKeyParams());

            shared = exchPair.getSharedValue();

            return new BCNHPublicKey((NHPublicKeyParameters)exchPair.getPublicKey()) {
    }
    else        {
            shared = agreement.calculateAgreement(otherPartyKey.getKeyParams());

            return null;
        }
    }

    public func engineGenerateSecret(): Array<Int8> {
    let rv: Array<Int8> = Arrays.clone(shared)
    shared.fill((byte)0)
    return rv
    }

    public func doCalcSecret(): Array<Int8> {
    return engineGenerateSecret()
    }

}