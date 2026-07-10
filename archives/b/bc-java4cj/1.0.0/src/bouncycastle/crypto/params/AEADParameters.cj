// AEADParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.AEADParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class AEADParameters {

    public func getKey(): KeyParameter {
    return key
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func getAssociatedText(): Array<Int8> {
    return Arrays.clone(associatedText)
    }

    public func getNonce(): Array<Int8> {
    return Arrays.clone(nonce)
    }

}