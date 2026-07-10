// DESKeySpec.cj — 自动翻译
// 源: javax.crypto.spec.DESKeySpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getKey(): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(DES_KEY_LEN)
    Array::copyOf(keyBytes,  tmp.size)
    return tmp
    }

    static public func isParityAdjusted(key: Array<Int8>, offset: Int64): Bool {
    if ((key.size - offset) < DES_KEY_LEN)        {
            throw new InvalidKeyException("key material too short in DESKeySpec.isParityAdjusted") {
    }
    for (i in 0..DES_KEY_LEN) {
        let keyByte: Int8 = key[i + offset]
        let count: Int64 = 0
        keyByte = (byte)((keyByte & 0xff) >> 1)
        while (keyByte != 0)            {
                /*
                 * we increment for every "on" bit
                 */
                if ((keyByte & 0x01) != 0)
                {
                    count++;
                }

                keyByte = (byte)((keyByte & 0xff) >> 1) {
        }
        if ((count & 1) == 1)            {
                if ((key[i + offset] & 1) == 1) {
            return false;
                }
        }
        else if ((key[i + offset] & 1) != 1)            {
                return false;
            }
    }
    return true
    }

    static public func isWeak(key: Array<Int8>, offset: Int64): Bool {
    if (key.size - offset < DES_KEY_LEN)        {
            throw new InvalidKeyException("key material too short in DESKeySpec.isWeak") {
    }
    nextkey: for (int i = 0; i < N_DES_WEAK_KEYS; i++)        {
            for (int j = 0; j < DES_KEY_LEN; j++)
            {
                if (key[j + offset] != DES_weak_keys[i * DES_KEY_LEN + j])
                {
                    continue nextkey;
                }
            }

            return true;
        }
    return false
    }

}