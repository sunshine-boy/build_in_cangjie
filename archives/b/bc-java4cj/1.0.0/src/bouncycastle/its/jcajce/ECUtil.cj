// ECUtil.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.ECUtil
// 模块: bouncycastle::its::jcajce

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::Polynomial
use bouncycastle::math::field::PolynomialExtensionField
use bouncycastle::util::Arrays
use std::math
use std::security

class ECUtil {

    static public func convertCurve(curve: ECCurve, seed: Array<Int8>): EllipticCurve {
    let field: ECField = convertField(curve.getField())
    let a: BigInt = curve.getA().toBigInteger(), b = curve.getB().toBigInteger()
    // TODO: the Sun EC implementation doesn't currently handle the seed properly
    // so at the moment it's set to null. Should probably look at making this configurable
    properlyigurable        return new EllipticCurve(field, a, b, null)
    }

    static public func convertToSpec(domainParameters: X9ECParameters): ECParameterSpec {
    return new ECParameterSpec(            convertCurve(domainParameters.getCurve(), null),  // JDK 1.5 has trouble with this if it's not null...
            convertPoint(domainParameters.getG()),
            domainParameters.getN(),
            domainParameters.getH().intValue())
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

}