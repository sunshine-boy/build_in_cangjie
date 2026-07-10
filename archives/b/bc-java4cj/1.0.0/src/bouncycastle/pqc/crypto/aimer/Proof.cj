// Proof.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.Proof
// 模块: bouncycastle::pqc::crypto::aimer

class Proof {

    static public func getByteSize(params: AIMerParameters): Int64 {
    return params.getAimerLogN() * params.getAimerSeedSize() +            params.getAimerCommitSize() +            params.getAim2NumBytesField() * (3 + params.getAimerL())
    // 3 = deltaPt + deltaC + missingAlphaShare
    }

}