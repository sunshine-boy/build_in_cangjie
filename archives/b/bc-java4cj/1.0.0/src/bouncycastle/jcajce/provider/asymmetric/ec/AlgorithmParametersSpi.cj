// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use std::io
use std::security

class AlgorithmParametersSpi {

    public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1"
    }

    public func engineInit(algorithmParameterSpec: AlgorithmParameterSpec) {
    if (algorithmParameterSpec instanceof ECNamedCurveGenParameterSpec)        {
            ECNamedCurveGenParameterSpec ecGenParameterSpec = (ECNamedCurveGenParameterSpec)algorithmParameterSpec;
            X9ECParameters params = ECNamedCurveTable.getByName(ecGenParameterSpec.name);

            curveName = ecGenParameterSpec.name;
            ecParameterSpec = new ECNamedCurveParameterSpec(curveName, params.getCurve(), params.getG(), params.getN(), params.getH(), params.getSeed()) {
    }
    else if (algorithmParameterSpec instanceof ECParameterSpec)        {
            curveName = null;
            ecParameterSpec = (ECParameterSpec)algorithmParameterSpec;
        }
    else        {
            throw new InvalidParameterSpecException("AlgorithmParameterSpec class not recognized: " + algorithmParameterSpec.type.getName());
        }
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (ECParameterSpec.class.isAssignableFrom(paramSpec) || paramSpec == AlgorithmParameterSpec.class) {
        return ecParameterSpec
    }
    else if (ECNamedCurveGenParameterSpec.class.isAssignableFrom(paramSpec) && curveName != null)        {
            return new ECNamedCurveGenParameterSpec(curveName);
        }
    throw new InvalidParameterSpecException("EC AlgorithmParameters cannot convert to " + paramSpec.name)
    }

    public func engineGetEncoded(): Array<Int8> {
    return engineGetEncoded("ASN.1")
    }

    public func engineToString(): String {
    return "EC Parameters"
    }

}