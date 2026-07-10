// ECGOST3410NamedCurveTable.cj — 自动翻译
// 源: org.bouncycastle.jce.ECGOST3410NamedCurveTable
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use std::collection

class ECGOST3410NamedCurveTable {

    static public func getParameterSpec(name: String): ECNamedCurveParameterSpec {
    let ecP: X9ECParameters = ECGOST3410NamedCurves.getByNameX9(name)
    if (ecP == null)        {
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.tryFromID(name);
            if (oid != null)
            {
                ecP = ECGOST3410NamedCurves.getByOIDX9(oid) {
        ;
            }
    }
    if (ecP == null) {
        return null
    }
    return new ECNamedCurveParameterSpec(                                        name,                                        ecP.getCurve(),                                        ecP.getG(),                                        ecP.getN(),                                        ecP.getH(),                                        ecP.getSeed())
    }

    static public func getNames(): Enumeration {
    return ECGOST3410NamedCurves.getNames()
    }

}