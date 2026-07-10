// KeyGeneration.cj — 自动翻译
// 源: org.bouncycastle.mls.KeyGeneration
// 模块: bouncycastle::mls

use bouncycastle::mls::crypto::Secret
use bouncycastle::util::Arrays

class KeyGeneration {

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: KeyGeneration = (o as KeyGeneration)
    return generation == that.generation && Arrays.constantTimeAreEqual(key, that.key) && Arrays.constantTimeAreEqual(nonce, that.nonce)
    }

}