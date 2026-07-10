// KeyAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost.KeyAgreementSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost

use bouncycastle::asn1::x9::X9IntegerConverter
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::agreement::ECVKOAgreement
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithUKM
use bouncycastle::jcajce::provider::asymmetric::ec::BCECPublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use std::security

interface KeyAgreementSpi {

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (parameters == null)        {
            throw new IllegalStateException(kaAlgorithm + " not initialised.") {
    }
    if (!lastPhase)        {
            throw new IllegalStateException(kaAlgorithm + " can only be between two parties.") {
    }
    var pubKey: CipherParameters
    {
            if (!(key instanceof PublicKey))
            {
                throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                    + getSimpleName(ECPublicKey.class) + " for doPhase");
            }

            pubKey = generatePublicKeyParameter((PublicKey)key);
        }
    try        {
            result = agreement.calculateAgreement(pubKey);
        }
    catch (final Exception e)        {
            throw new InvalidKeyException("calculation failed: " + e.getMessage())
            {
                public Throwable getCause()
                            {
                                return e;
                            }
            };
        }
    return null
    }

    public func getCause(): Error {
    return e
    }

    public func doInitFromKey(key: Key, parameterSpec: AlgorithmParameterSpec, random: SecureRandom) {
    if (!(key instanceof PrivateKey))        {
            throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                + getSimpleName(ECPrivateKey.class) + " for initialisation") {
    }
    if (parameterSpec != null && !(parameterSpec instanceof UserKeyingMaterialSpec))        {
            throw new InvalidAlgorithmParameterException("No algorithm parameters supported") {
    }
    let privKey: ECPrivateKeyParameters = (ECUtil.generatePrivateKeyParameter((PrivateKey)key) as ECPrivateKeyParameters)
    this.parameters = privKey.getParameters()
    (if(ukmParameters = (parameterSpec instanceof UserKeyingMaterialSpec)) { ((UserKeyingMaterialSpec)parameterSpec).getUserKeyingMaterial() } else { null })
    agreement.init(new ParametersWithUKM(privKey, ukmParameters))
    }

    static public func getSimpleName(clazz: Type): String {
    let fullName: String = clazz.name
    return fullName.slice(fullName.lastIndexOf('.') + 1)
    }

    public func doCalcSecret(): Array<Int8> {
    return result
    }

}