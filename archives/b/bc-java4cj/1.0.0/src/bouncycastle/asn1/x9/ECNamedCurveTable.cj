// ECNamedCurveTable.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.ECNamedCurveTable
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::anssi::ANSSINamedCurves
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::gm::GMNamedCurves
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::sec::SECNamedCurves
use bouncycastle::asn1::teletrust::TeleTrusTNamedCurves
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::internal::asn1::cryptlib::CryptlibObjectIdentifiers
use std::collection

class that {

    static public func getByName(name: String): X9ECParameters {
    let ecP: X9ECParameters = X962NamedCurves.getByName(name)
    if (ecP == null)        {
            ecP = SECNamedCurves.getByName(name) {
    }
    if (ecP == null)        {
            ecP = NISTNamedCurves.getByName(name) {
    }
    if (ecP == null)        {
            ecP = TeleTrusTNamedCurves.getByName(name) {
    }
    if (ecP == null)        {
            ecP = ANSSINamedCurves.getByName(name) {
    }
    if (ecP == null)        {
            ecP = ECGOST3410NamedCurves.getByNameX9(name) {
    }
    if (ecP == null)        {
            ecP = GMNamedCurves.getByName(name) {
    }
    return ecP
    }

    static public func getByNameLazy(name: String): X9ECParametersHolder {
    let holder: X9ECParametersHolder = X962NamedCurves.getByNameLazy(name)
    if (null == holder)        {
            holder = SECNamedCurves.getByNameLazy(name) {
    }
    if (null == holder)        {
            holder = NISTNamedCurves.getByNameLazy(name) {
    }
    if (null == holder)        {
            holder = TeleTrusTNamedCurves.getByNameLazy(name) {
    }
    if (null == holder)        {
            holder = ANSSINamedCurves.getByNameLazy(name) {
    }
    if (null == holder)        {
            holder = ECGOST3410NamedCurves.getByNameLazy(name) {
    }
    if (null == holder)        {
            holder = GMNamedCurves.getByNameLazy(name) {
    }
    return holder
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    let oid: ASN1ObjectIdentifier = X962NamedCurves.getOID(name)
    if (oid == null)        {
            oid = SECNamedCurves.getOID(name) {
    }
    if (oid == null)        {
            oid = NISTNamedCurves.getOID(name) {
    }
    if (oid == null)        {
            oid = TeleTrusTNamedCurves.getOID(name) {
    }
    if (oid == null)        {
            oid = ANSSINamedCurves.getOID(name) {
    }
    if (oid == null)        {
            oid = ECGOST3410NamedCurves.getOID(name) {
    }
    if (oid == null)        {
            oid = GMNamedCurves.getOID(name) {
    }
    if (oid == null && name == "curve25519") {
        oid = CryptlibObjectIdentifiers.curvey25519
    }
    return oid
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    let name: String = X962NamedCurves.getName(oid)
    if (name == null)        {
            name = SECNamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = NISTNamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = TeleTrusTNamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = ANSSINamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = ECGOST3410NamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = GMNamedCurves.getName(oid) {
    }
    if (name == null)        {
            name = CustomNamedCurves.getName(oid) {
    }
    return name
    }

    static public func getByOID(oid: ASN1ObjectIdentifier): X9ECParameters {
    let ecP: X9ECParameters = X962NamedCurves.getByOID(oid)
    if (ecP == null)        {
            ecP = SECNamedCurves.getByOID(oid) {
    }
    // NOTE: All the NIST curves are currently from SEC, so no point in redundant OID lookup
    ID lookup        if (ecP == null)        {
            ecP = TeleTrusTNamedCurves.getByOID(oid);
        }
    if (ecP == null)        {
            ecP = ANSSINamedCurves.getByOID(oid) {
    }
    if (ecP == null)        {
            ecP = ECGOST3410NamedCurves.getByOIDX9(oid) {
    }
    if (ecP == null)        {
            ecP = GMNamedCurves.getByOID(oid) {
    }
    return ecP
    }

    static public func getByOIDLazy(oid: ASN1ObjectIdentifier): X9ECParametersHolder {
    let holder: X9ECParametersHolder = X962NamedCurves.getByOIDLazy(oid)
    if (null == holder)        {
            holder = SECNamedCurves.getByOIDLazy(oid) {
    }
    // NOTE: All the NIST curves are currently from SEC, so no point in redundant OID lookup
    ID lookup        if (null == holder)        {
            holder = TeleTrusTNamedCurves.getByOIDLazy(oid);
        }
    if (null == holder)        {
            holder = ANSSINamedCurves.getByOIDLazy(oid) {
    }
    if (null == holder)        {
            holder = ECGOST3410NamedCurves.getByOIDLazy(oid) {
    }
    if (null == holder)        {
            holder = GMNamedCurves.getByOIDLazy(oid) {
    }
    return holder
    }

    static public func getNames(): Enumeration {
    let v: Vector = Vector()
    addEnumeration(v, X962NamedCurves.getNames())
    addEnumeration(v, SECNamedCurves.getNames())
    addEnumeration(v, NISTNamedCurves.getNames())
    addEnumeration(v, TeleTrusTNamedCurves.getNames())
    addEnumeration(v, ANSSINamedCurves.getNames())
    addEnumeration(v, ECGOST3410NamedCurves.getNames())
    addEnumeration(v, GMNamedCurves.getNames())
    return v.elements()
    }

    static public func addEnumeration(v: Vector, e: Enumeration) {
    while (e.hasMoreElements())        {
            v.addElement(e.nextElement()) {
    }
    }

}