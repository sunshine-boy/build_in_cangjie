// LMOtsPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMOtsPrivateKey
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest

class LMOtsPrivateKey {

    public func getParameter(): LMOtsParameters {
    return parameter
    }

    public func getI(): Array<Int8> {
    return I
    }

    public func getQ(): Int64 {
    return q
    }

    public func getMasterSecret(): Array<Int8> {
    return masterSecret
    }

}