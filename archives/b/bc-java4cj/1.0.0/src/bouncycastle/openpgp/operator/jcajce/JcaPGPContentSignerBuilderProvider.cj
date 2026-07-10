// JcaPGPContentSignerBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilderProvider
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPContentSignerBuilderProvider
use std::security

class JcaPGPContentSignerBuilderProvider {

    public func setDigestProvider(provider: Provider): JcaPGPContentSignerBuilderProvider {
    this.digestProvider = provider
    return this
    }

    public func setSecurityProvider(provider: Provider): JcaPGPContentSignerBuilderProvider {
    this.securityProvider = provider
    return this
    }

    public func setSecureRandom(random: SecureRandom): JcaPGPContentSignerBuilderProvider {
    this.secureRandom = random
    return this
    }

    public func get(signingKey: PGPPublicKey): PGPContentSignerBuilder {
    let builder: JcaPGPContentSignerBuilder = new JcaPGPContentSignerBuilder(            signingKey.getAlgorithm(), hashAlgorithmId)
    if (digestProvider != null)        {
            builder.setDigestProvider(digestProvider) {
    }
    if (securityProvider != null)        {
            builder.setProvider(securityProvider) {
    }
    if (secureRandom != null)        {
            builder.setSecureRandom(secureRandom) {
    }
    return builder
    }

}