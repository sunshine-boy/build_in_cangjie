// GMKeyExchangeSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.GMKeyExchangeSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::agreement::SM2KeyExchange
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::SM2KeyExchangePrivateParameters
use bouncycastle::crypto::params::SM2KeyExchangePublicParameters
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::jcajce::spec::SM2KeyExchangeSpec
use bouncycastle::util::Arrays
use std::security

class GMKeyExchangeSpi {

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (spec == null)        {
            throw new IllegalStateException(kaAlgorithm + " not initialised.") {
    }
    if (!lastPhase)        {
            throw new IllegalStateException(kaAlgorithm + " can only be between two parties.") {
    }
    if (!(key instanceof BCECPublicKey))        {
            throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                + getSimpleName(BCECPublicKey.class) + " for doPhase") {
    }
    let staticKey: ECPublicKeyParameters = (ECUtils.generatePublicKeyParameter((PublicKey)key) as ECPublicKeyParameters)
    let ephemeralKey: ECPublicKeyParameters = (ECUtils.generatePublicKeyParameter(spec.getOtherPartyEphemeralKey()) as ECPublicKeyParameters)
    let parameters: ParametersWithID = new ParametersWithID(new SM2KeyExchangePublicParameters(staticKey, ephemeralKey),            spec.getOtherPartyId())
    result = engine.calculateKey(128, parameters)
    return null
    }

    public func doInitFromKey(key: Key, parameterSpec: AlgorithmParameterSpec, random: SecureRandom) {
    if (parameterSpec != null && !(parameterSpec instanceof SM2KeyExchangeSpec))        {
            throw new InvalidAlgorithmParameterException("No algorithm parameters supported") {
    }
    if (!(key instanceof PrivateKey))        {
            throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                + getSimpleName(BCECPrivateKey.class) + " for initialisation") {
    }
    spec = (SM2KeyExchangeSpec)parameterSpec
    let staticKey: ECPrivateKeyParameters = (ECUtils.generatePrivateKeyParameter((PrivateKey)key) as ECPrivateKeyParameters)
    let ephemeralKey: ECPrivateKeyParameters = (ECUtils.generatePrivateKeyParameter(spec.getEphemeralPrivateKey()) as ECPrivateKeyParameters)
    let parameters: ParametersWithID = new ParametersWithID(new SM2KeyExchangePrivateParameters(spec.isInitiator(), staticKey, ephemeralKey), spec.getId())
    engine.init(parameters)
    }

    static public func getSimpleName(clazz: Type): String {
    let fullName: String = clazz.name
    return fullName.slice(fullName.lastIndexOf('.') + 1)
    }

    public func doCalcSecret(): Array<Int8> {
    return Arrays.clone(result)
    }

}