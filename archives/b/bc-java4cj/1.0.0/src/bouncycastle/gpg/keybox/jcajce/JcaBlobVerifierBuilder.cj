// JcaBlobVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.jcajce.JcaBlobVerifierBuilder
// 模块: bouncycastle::gpg::keybox::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use std::security

class JcaBlobVerifierBuilder {

    public func setProvider(provider: Provider): JcaBlobVerifierBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(): JcaBlobVerifier {
    return JcaBlobVerifier(helper)
    }

}