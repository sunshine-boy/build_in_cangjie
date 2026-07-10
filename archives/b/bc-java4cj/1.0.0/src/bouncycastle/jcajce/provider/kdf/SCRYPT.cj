// SCRYPT.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.kdf.SCRYPT
// 模块: bouncycastle::jcajce::provider::kdf

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::util::SpiUtil

class SCRYPT {

    public func configure(provider: ConfigurableProvider) {
    if (SpiUtil.hasKDF())            {
                addKDFAlgorithm(provider, "SCRYPT", PREFIX + "ScryptSpi$ScryptWithUTF8") {
    }
    }

}