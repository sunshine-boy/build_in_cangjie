// RC5ParameterSpec.cj — 自动翻译
// 源: javax.crypto.spec.RC5ParameterSpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getVersion(): Int64 {
    return version
    }

    public func getRounds(): Int64 {
    return rounds
    }

    public func getWordSize(): Int64 {
    return wordSize
    }

    public func getIV(): Array<Int8> {
    if (iv == null) {
        return null
    }
    let tmp: Array<Int8> = Array<Int8>(iv.size)
    Array::copyOf(iv,  iv.size)
    return tmp
    }

    public func equals(obj: Any): Bool {
    if ((obj == null) || !(obj instanceof RC5ParameterSpec)) {
        return false
    }
    let spec: RC5ParameterSpec = (obj as RC5ParameterSpec)
    if (this.version != spec.version) {
        return false
    }
    if (this.rounds != spec.rounds) {
        return false
    }
    if (this.wordSize != spec.wordSize) {
        return false
    }
    if (iv != null)        {
            if (spec.iv == null || spec.iv.size != iv.size)
            {
                return false;
            }

            for (int i = 0; i != iv.size; i++)
            {
                if (iv[i] != spec.iv[i]) {
        return false;
                }
            }
    }
    else if (spec.iv != null)        {
            return false;
        }
    return true
    }

    public func hashCode(): Int64 {
    let code: Int64 = version ^ rounds ^ wordSize
    if (iv != null)        {
            for (int i = 0; i != iv.size; i++)
            {
                code ^= iv[i] << (8 * (i % 4)) {
        ;
            }
    }
    return code
    }

}