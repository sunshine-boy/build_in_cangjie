// ProviderUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.ProviderUtil
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::config::ProviderConfigurationPermission
use bouncycastle::jce::spec::ECParameterSpec
use std::io
use std::security

class ProviderUtil {

    static public func getEcImplicitlyCa(): ECParameterSpec {
    let spec: ECParameterSpec = (threadSpec.get() as ECParameterSpec)
    if (spec != null) {
        return spec
    }
    return ecImplicitCaParams
    }

}