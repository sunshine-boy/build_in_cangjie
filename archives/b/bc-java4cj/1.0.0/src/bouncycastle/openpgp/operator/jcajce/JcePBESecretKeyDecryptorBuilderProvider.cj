// JcePBESecretKeyDecryptorBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilderProvider
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilder
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilderProvider
use std::security

class JcePBESecretKeyDecryptorBuilderProvider {

    public func setProvider(provider: Provider): JcePBESecretKeyDecryptorBuilderProvider {
    this.provider = provider
    return this
    }

    public func provide(): PBESecretKeyDecryptorBuilder {
    let b: JcePBESecretKeyDecryptorBuilder = new JcePBESecretKeyDecryptorBuilder(digestCalculatorProviderBuilder.build())
    if (provider != null)        {
            b.setProvider(provider) {
    }
    return b
    }

}