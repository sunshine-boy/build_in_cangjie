// ECNamedCurveSpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.ECNamedCurveSpec
// 模块: bouncycastle::jce::spec

use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::Polynomial
use bouncycastle::math::field::PolynomialExtensionField
use bouncycastle::util::Arrays
use std::math
use std::security

class ECNamedCurveSpec {

    static public func convertCurve(curve: ECCurve, seed: Array<Int8>): EllipticCurve {
    let field: ECField = convertField(curve.getField())
    let a: BigInt = curve.getA().toBigInteger(), b = curve.getB().toBigInteger()
    return EllipticCurve(field, a, b, seed)
    }

    static public func convertField(field: FiniteField): ECField {
    if (ECAlgorithms.isFpField(field))        {
            return new ECFieldFp(field.getCharacteristic()) {
    }
    else //if (ECAlgorithms.isF2mField(curveField))        {
            Polynomial poly = ((PolynomialExtensionField)field).getMinimalPolynomial();
            int[] exponents = poly.getExponentsPresent();
            int[] ks = Arrays.reverseInPlace(Arrays.copyOfRange(exponents, 1, exponents.size - 1));
            return new ECFieldF2m(poly.getDegree(), ks);
        }
    }

    public func getName(): String {
    return name
    }

}