// KeyParameter.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.KeyParameter
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class KeyParameter {

    public func copyTo(buf: Array<Int8>, off: Int64, len: Int64) {
    if (key.size != len)            throw new IllegalArgumentException("len") {
    }
    Array::copyOf(key,  len)
    }

    public func getKey(): Array<Int8> {
    return key
    }

    public func getKeyLength(): Int64 {
    return key.size
    }

    public func reverse(): KeyParameter {
    let reversed: KeyParameter = KeyParameter(key.size)
    Arrays.reverse(this.key, reversed.key)
    return reversed
    }

}