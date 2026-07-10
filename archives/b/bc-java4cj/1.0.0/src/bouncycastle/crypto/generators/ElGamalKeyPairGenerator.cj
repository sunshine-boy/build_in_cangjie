// ElGamalKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.ElGamalKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::ElGamalKeyGenerationParameters
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use std::math

class ElGamalKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (ElGamalKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("ElGamalKeyGen", ConstraintUtils.bitsOfSecurityFor(this.param.getParameters().getP()), this.param.getParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let helper: DHKeyGeneratorHelper = DHKeyGeneratorHelper.INSTANCE
    let egp: ElGamalParameters = param.getParameters()
    let dhp: DHParameters = new DHParameters(egp.getP(), egp.getG(), null, egp.getL())
    let x: BigInt = helper.calculatePrivate(dhp, param.getRandom())
    let y: BigInt = helper.calculatePublic(dhp, x)
    return new AsymmetricCipherKeyPair(            new ElGamalPublicKeyParameters(y, egp),            new ElGamalPrivateKeyParameters(x, egp))
    }

}