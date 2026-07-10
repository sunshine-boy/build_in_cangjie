// GOST3410NamedParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GOST3410NamedParameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1ObjectIdentifier
use std::collection
use std::math

class GOST3410NamedParameters {

    static public func getByOID(oid: ASN1ObjectIdentifier): GOST3410ParamSetParameters {
    return (params[oid] as GOST3410ParamSetParameters)
    }

    static public func getNames(): Enumeration {
    return objIds.keys()
    }

    static public func getByName(name: String): GOST3410ParamSetParameters {
    let oid: ASN1ObjectIdentifier = (objIds[name] as ASN1ObjectIdentifier)
    if (oid != null)        {
            return (GOST3410ParamSetParameters)params.get(oid) {
    }
    return null
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    return (objIds[name] as ASN1ObjectIdentifier)
    }

}