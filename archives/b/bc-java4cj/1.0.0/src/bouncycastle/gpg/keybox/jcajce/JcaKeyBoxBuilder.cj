// JcaKeyBoxBuilder.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.jcajce.JcaKeyBoxBuilder
// 模块: bouncycastle::gpg::keybox::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use std::io
use std::security

class JcaKeyBoxBuilder {

    public func setProvider(provider: Provider): JcaKeyBoxBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(input: InputStream): JcaKeyBox {
    return new JcaKeyBox(input, new JcaKeyFingerprintCalculator(), new JcaBlobVerifier(helper))
    }

}