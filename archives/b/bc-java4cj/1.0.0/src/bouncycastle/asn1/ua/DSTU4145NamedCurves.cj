// DSTU4145NamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145NamedCurves
// 模块: bouncycastle::asn1::ua

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::WNafUtil
use std::math

class DSTU4145NamedCurves {

    static public func configureBasepoint(curve: ECCurve, x: BigInt, y: BigInt): ECPoint {
    let G: ECPoint = curve.createPoint(x, y)
    WNafUtil.configureBasepoint(G)
    return G
    }

    static public func getOIDs(): Array<ASN1ObjectIdentifier> {
    let result: Array<ASN1ObjectIdentifier> = Array<ASN1ObjectIdentifier>(OIDS.size)
    Array::copyOf(OIDS,  OIDS.size)
    return result
    }

    static public func getByOID(oid: ASN1ObjectIdentifier): ECDomainParameters {
    if (oid.on(OID_BASE))        {
            for (int i = 0; i < 10; ++i)
            {
                if (OIDS[i].equals(oid)) {
        return DOMAIN_PARAMETERS[i];
                }
            }
    }
    return null
    }

}