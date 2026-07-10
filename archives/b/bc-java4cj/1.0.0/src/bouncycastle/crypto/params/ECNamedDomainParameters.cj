// ECNamedDomainParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECNamedDomainParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class ECNamedDomainParameters {

    static public func lookup(name: ASN1ObjectIdentifier): ECNamedDomainParameters {
    let x9: X9ECParameters = CustomNamedCurves.getByOID(name)
    if (x9 == null)        {
            x9 = ECNamedCurveTable.getByOID(name) {
    }
    return ECNamedDomainParameters(name, x9)
    }

    public func getName(): ASN1ObjectIdentifier {
    return name
    }

}