// GenericPolynomialExtensionField.cj — 自动翻译
// 源: org.bouncycastle.math.field.GenericPolynomialExtensionField
// 模块: bouncycastle::math::field

use bouncycastle::util::Integers
use std::math

class GenericPolynomialExtensionField {

    public func getCharacteristic(): BigInt {
    return subfield.getCharacteristic()
    }

    public func getDimension(): Int64 {
    return subfield.getDimension() * minimalPolynomial.getDegree()
    }

    public func getSubfield(): FiniteField {
    return subfield
    }

    public func getDegree(): Int64 {
    return minimalPolynomial.getDegree()
    }

    public func getMinimalPolynomial(): Polynomial {
    return minimalPolynomial
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof GenericPolynomialExtensionField)) {
        return false
    }
    let other: GenericPolynomialExtensionField = (obj as GenericPolynomialExtensionField)
    return subfield == other.subfield && minimalPolynomial == other.minimalPolynomial
    }

    public func hashCode(): Int64 {
    return subfield.hash()            ^ Integers.rotateLeft(minimalPolynomial.hash(), 16)
    }

}