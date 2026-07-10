// ECUtils.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.ECUtils
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::collection
use std::math
use std::security

class ECUtils {

    static public func getOID(curveName: String): ASN1ObjectIdentifier {
    let firstChar: Rune = curveName[0]
    if (firstChar >= '0' && firstChar <= '2')        {
            try
            {
                return new ASN1ObjectIdentifier(curveName);
            }
            catch (Exception e) {
        }
    }
    return null
    }

}