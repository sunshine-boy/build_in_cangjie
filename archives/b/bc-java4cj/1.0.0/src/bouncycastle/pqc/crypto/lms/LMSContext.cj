// LMSContext.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSContext
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest

class LMSContext {

    public func getSignature(): Any {
    return signature
    }

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName()
    }

    public func getDigestSize(): Int64 {
    return digest.getDigestSize()
    }

    public func update(in: Int8) {
    digest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return digest.doFinal(out, outOff)
    }

    public func reset() {
    digest.reset()
    }

}