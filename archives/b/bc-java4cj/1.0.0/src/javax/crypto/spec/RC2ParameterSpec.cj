// RC2ParameterSpec.cj — 自动翻译
// 源: javax.crypto.spec.RC2ParameterSpec
// 模块: javax::crypto::spec

use std::security

class specifies {

    public func getEffectiveKeyBits(): Int64 {
    return effectiveKeyBits
    }

    public func getIV(): Array<Int8> {
    if (iv == null) {
        return null
    }
    let tmp: Array<Int8> = Array<Int8>(iv.size)
    Array::copyOf(iv,  tmp.size)
    return tmp
    }

    public func equals(obj: Any): Bool {
    if ((obj == null) || !(obj instanceof RC2ParameterSpec)) {
        return false
    }
    let spec: RC2ParameterSpec = (obj as RC2ParameterSpec)
    if (this.effectiveKeyBits != spec.effectiveKeyBits) {
        return false
    }
    if (iv != null)        {
            if (spec.iv == null)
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
    throw Error("Not yet implemented")
    }

}