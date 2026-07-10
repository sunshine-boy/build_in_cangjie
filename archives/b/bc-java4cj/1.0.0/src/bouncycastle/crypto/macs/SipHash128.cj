// SipHash128.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.SipHash128
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::DataLengthException
use bouncycastle::util::Pack

class SipHash128 {

    public func getAlgorithmName(): String {
    return "SipHash128-" + c + "-" + d
    }

    public func getMacSize(): Int64 {
    return 16
    }

    public func doFinal(): Int64 {
    throw new IllegalStateException("doFinal() is not supported")
    }

    public func reset() {
    super.reset()
    v1 ^= 0xeeL
    }

}