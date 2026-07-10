// TweakableBlockCipherParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.TweakableBlockCipherParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class TweakableBlockCipherParameters {

    public func getKey(): KeyParameter {
    return key
    }

    public func getTweak(): Array<Int8> {
    return tweak
    }

}