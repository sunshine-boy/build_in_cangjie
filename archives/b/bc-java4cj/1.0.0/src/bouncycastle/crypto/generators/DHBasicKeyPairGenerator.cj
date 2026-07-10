// DHBasicKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DHBasicKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::DHKeyGenerationParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use std::math

class DHBasicKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (DHKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("DHBasicKeyGen", ConstraintUtils.bitsOfSecurityFor(this.param.getParameters().getP()), this.param.getParameters(), CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let helper: DHKeyGeneratorHelper = DHKeyGeneratorHelper.INSTANCE
    let dhp: DHParameters = param.getParameters()
    let x: BigInt = helper.calculatePrivate(dhp, param.getRandom())
    let y: BigInt = helper.calculatePublic(dhp, x)
    return new AsymmetricCipherKeyPair(            new DHPublicKeyParameters(y, dhp),            new DHPrivateKeyParameters(x, dhp))
    }

}