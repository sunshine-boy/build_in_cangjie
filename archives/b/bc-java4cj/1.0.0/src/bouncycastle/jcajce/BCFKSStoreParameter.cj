// BCFKSStoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jcajce.BCFKSStoreParameter
// 模块: bouncycastle::jcajce

use bouncycastle::crypto::util::PBKDFConfig
use std::io
use std::security

class does {

    public func getOutputStream(): OutputStream {
    return out
    }

    public func getStorePBKDFConfig(): PBKDFConfig {
    return storeConfig
    }

}