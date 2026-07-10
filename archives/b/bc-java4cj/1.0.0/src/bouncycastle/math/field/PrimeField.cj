// PrimeField.cj — 自动翻译
// 源: org.bouncycastle.math.field.PrimeField
// 模块: bouncycastle::math::field

use std::math

class PrimeField {

    public func getCharacteristic(): BigInt {
    return characteristic
    }

    public func getDimension(): Int64 {
    return 1
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof PrimeField)) {
        return false
    }
    let other: PrimeField = (obj as PrimeField)
    return characteristic == other.characteristic
    }

    public func hashCode(): Int64 {
    return characteristic.hash()
    }

}