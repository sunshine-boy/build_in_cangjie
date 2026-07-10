// ECNamedCurveTable.cj — 自动翻译
// 源: org.bouncycastle.jce.ECNamedCurveTable
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use std::collection

class ECNamedCurveTable {

    static public func getParameterSpec(name: String): ECNamedCurveParameterSpec {
    let oid: ASN1ObjectIdentifier = ASN1ObjectIdentifier.tryFromID(name)
    var ecP: X9ECParameters
    if (oid != null)        {
            ecP = org.bouncycastle.crypto.ec.CustomNamedCurves.getByOID(oid) {
    }
    else        {
            ecP = org.bouncycastle.crypto.ec.CustomNamedCurves.getByName(name);
        }
    if (ecP == null)        {
            if (oid != null)
            {
                ecP = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid);
            }
            else
            {
                ecP = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName(name) {
        ;
            }
    }
    if (ecP == null) {
        return null
    }
    return new ECNamedCurveParameterSpec(                                        name,                                        ecP.getCurve(),                                        ecP.getG(),                                        ecP.getN(),                                        ecP.getH(),                                        ecP.getSeed())
    }

    static public func getNames(): Enumeration {
    return org.bouncycastle.asn1.x9.ECNamedCurveTable.getNames()
    }

}