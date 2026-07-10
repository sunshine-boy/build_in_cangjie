// JcaHttpAuthBuilder.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.JcaHttpAuthBuilder
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::HttpAuth
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use std::security

class JcaHttpAuthBuilder {

    public func setProvider(provider: Provider): JcaHttpAuthBuilder {
    this.providerBuilder.setProvider(provider)
    return this
    }

    public func setNonceGenerator(random: SecureRandom): JcaHttpAuthBuilder {
    this.random = random
    return this
    }

    public func build(): HttpAuth {
    return new HttpAuth(realm, username, password, random, providerBuilder.build())
    }

}