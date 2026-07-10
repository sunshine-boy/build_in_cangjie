// IESKEMParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.IESKEMParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class IESKEMParameterSpec {

    public func getRecipientInfo(): Array<Int8> {
    return Arrays.clone(recipientInfo)
    }

    public func hasUsePointCompression(): Bool {
    return usePointCompression
    }

}