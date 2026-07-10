// PKCS12LoadStoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKCS12LoadStoreParameter
// 模块: bouncycastle::jcajce

use std::io
use std::security

class PKCS12LoadStoreParameter {

    public func setUseISO8859d1ForDecryption(enabled: Bool): Builder {
    this.useISO8859d1ForDecryption = enabled
    return this
    }

    public func build(): PKCS12LoadStoreParameter {
    return PKCS12LoadStoreParameter(this)
    }

    public func useISO8859d1ForDecryption(): Bool {
    return useISO8859d1ForDecryption
    }

}