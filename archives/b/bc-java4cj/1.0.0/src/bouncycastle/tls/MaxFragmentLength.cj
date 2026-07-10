// MaxFragmentLength.cj — 自动翻译
// 源: org.bouncycastle.tls.MaxFragmentLength
// 模块: bouncycastle::tls

class MaxFragmentLength {

    static public func isValid(maxFragmentLength: Int16): Bool {
    return maxFragmentLength >= pow2_9 && maxFragmentLength <= pow2_12
    }

}