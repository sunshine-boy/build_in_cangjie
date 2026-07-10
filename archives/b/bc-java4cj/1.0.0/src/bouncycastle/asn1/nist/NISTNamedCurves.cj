// NISTNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.nist.NISTNamedCurves
// 模块: bouncycastle::asn1::nist

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::sec::SECNamedCurves
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::util::Strings
use std::collection

class for {

    static public func getByName(name: String): X9ECParameters {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(null != oid) { SECNamedCurves.getByOID(oid) } else { null })
    }

    static public func getByNameLazy(name: String): X9ECParametersHolder {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(null != oid) { SECNamedCurves.getByOIDLazy(oid) } else { null })
    }

    static public func getByOID(oid: ASN1ObjectIdentifier): X9ECParameters {
    return (if(names.containsKey(oid)) { SECNamedCurves.getByOID(oid) } else { null })
    }

    static public func getByOIDLazy(oid: ASN1ObjectIdentifier): X9ECParametersHolder {
    return (if(names.containsKey(oid)) { SECNamedCurves.getByOIDLazy(oid) } else { null })
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    return (objIds[Strings.toUpperCase(name]) as ASN1ObjectIdentifier)
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    return (names[oid] as String)
    }

    static public func getNames(): Enumeration {
    return objIds.keys()
    }

}