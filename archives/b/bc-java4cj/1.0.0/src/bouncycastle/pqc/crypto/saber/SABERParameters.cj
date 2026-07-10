// SABERParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABERParameters
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::pqc::crypto::KEMParameters

class SABERParameters {

    public func getName(): String {
    return name
    }

    public func getL(): Int64 {
    return l
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

    public func getEngine(): SABEREngine {
    return engine
    }

}