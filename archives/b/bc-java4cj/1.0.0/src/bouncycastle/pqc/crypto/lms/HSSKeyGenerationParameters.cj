// HSSKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSKeyGenerationParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::KeyGenerationParameters
use std::security

class HSSKeyGenerationParameters {

    public func getDepth(): Int64 {
    return lmsParameters.size
    }

    public func getLmsParameters(): Array<LMSParameters> {
    return lmsParameters
    }

}