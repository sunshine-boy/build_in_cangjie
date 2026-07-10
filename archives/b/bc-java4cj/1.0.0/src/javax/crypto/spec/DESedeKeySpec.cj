// DESedeKeySpec.cj — 自动翻译
// 源: javax.crypto.spec.DESedeKeySpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getKey(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(DES_EDE_KEY_LEN)
    Array::copyOf(keyBytes,  tmp.size)
    return tmp
    }

    static public func isParityAdjusted(key: Array<Int8>, offset: Int64): Bool {
    if ((key.size - offset) < DES_EDE_KEY_LEN)        {
            throw new InvalidKeyException("key material too short in DESedeKeySpec.isParityAdjusted") {
    }
    return (DESKeySpec.isParityAdjusted(key, offset)                && DESKeySpec.isParityAdjusted(key, offset + 8)                && DESKeySpec.isParityAdjusted(key, offset + 16))
    }

}