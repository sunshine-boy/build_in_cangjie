// ContextParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.ContextParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class ContextParameterSpec {

    public func getContext(): Array<Int8> {
    return Arrays.clone(context)
    }

}