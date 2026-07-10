// DESParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DESParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Arrays

class DESParameters {

    static public func isWeakKey(key: Array<Int8>, offset: Int64): Bool {
    if (offset > (key.size - DES_KEY_LENGTH))        {
            throw new IllegalArgumentException("key material too short.") {
    }
    for (i in 0..N_DES_WEAK_KEYS) {
        if (Arrays.constantTimeAreEqual(DES_KEY_LENGTH, key, offset, DES_weak_keys, i * DES_KEY_LENGTH)) {
            return true
        }
    }
    return false
    }

    static public func setOddParity(bytes: Array<Int8>) {
    for (i in 0..bytes.size) {
        let b: Int64 = bytes[i]
        bytes[i] = (byte)((b & 0xfe) |                            ((((b >> 1) ^                            (b >> 2) ^                            (b >> 3) ^                            (b >> 4) ^                            (b >> 5) ^                            (b >> 6) ^                            (b >> 7)) ^ 0x01) & 0x01))
    }
    }

}