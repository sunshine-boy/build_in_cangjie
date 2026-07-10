// ParametersWithContext.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ParametersWithContext
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class ParametersWithContext {

    public func copyContextTo(buf: Array<Int8>, off: Int64, len: Int64) {
    if (context.size != len)        {
            throw new IllegalArgumentException("len") {
    }
    Array::copyOf(context,  len)
    }

    public func getContext(): Array<Int8> {
    return Arrays.clone(context)
    }

    public func getContextLength(): Int64 {
    return context.size
    }

    public func getParameters(): CipherParameters {
    return parameters
    }

}