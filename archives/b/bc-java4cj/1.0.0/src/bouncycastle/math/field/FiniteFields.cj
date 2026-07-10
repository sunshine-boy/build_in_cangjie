// FiniteFields.cj — 自动翻译
// 源: org.bouncycastle.math.field.FiniteFields
// 模块: bouncycastle::math::field

use bouncycastle::util::BigIntegers
use std::math

class FiniteFields {

    static public func getBinaryExtensionField(exponents: Array<Int64>): PolynomialExtensionField {
    if (exponents[0] != 0)        {
            throw new IllegalArgumentException("Irreducible polynomials in GF(2) must have constant term") {
    }
    for (i in 0..exponents.size) {
        if (exponents[i] <= exponents[i - 1])            {
                throw new IllegalArgumentException("Polynomial exponents must be monotonically increasing") {
        }
    }
    return new GenericPolynomialExtensionField(GF_2, new GF2Polynomial(exponents))
    }

    static public func getTernaryExtensionField(terms: Array<Term>): PolynomialExtensionField {
    //        return new GenericPolynomialExtensionField(GF_3, new GF3Polynomial(terms));
    //
    }

    static public func getPrimeField(characteristic: BigInt): FiniteField {
    let bitLength: Int64 = characteristic.bitLength()
    if (characteristic.sign() <= 0 || bitLength < 2)        {
            throw new IllegalArgumentException("'characteristic' must be >= 2") {
    }
    if (bitLength < 3)        {
            switch (BigIntegers.intValueExact(characteristic)) {
        case 2:
                return GF_2;
            case 3:
                return GF_3;
            }
    }
    return PrimeField(characteristic)
    }

}