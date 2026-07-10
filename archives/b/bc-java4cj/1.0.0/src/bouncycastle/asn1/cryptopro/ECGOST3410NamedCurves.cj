// ECGOST3410NamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class ECGOST3410NamedCurves {

    static public func configureBasepoint(curve: ECCurve, x: BigInt, y: BigInt): X9ECPoint {
    let G: ECPoint = curve.createPoint(x, y)
    WNafUtil.configureBasepoint(G)
    return X9ECPoint(G, false)
    }

    static public func configureCurve(curve: ECCurve): ECCurve {
    return curve
    }

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    public func createCurve(): ECCurve {
    let mod_p: BigInt = fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97")
    let mod_q: BigInt = fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893")
    return configureCurve(new ECCurve.Fp(                mod_p,                fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94"),                fromHex("A6"),                mod_q, ECConstants.ONE, true))
    }

    public func createParameters(): X9ECParameters {
    var S: Array<Int8>? = null
    let curve: ECCurve = getCurve()
    let G: X9ECPoint = configureBasepoint(curve,                ECConstants.ONE,                fromHex("8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"))
    return new X9ECParameters(curve, G, curve.getOrder(), curve.getCofactor(), S)
    }

    static public func getByNameX9(name: String): X9ECParameters {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(oid == null) { null } else { getByOIDX9(oid) })
    }

    static public func getByNameLazy(name: String): X9ECParametersHolder {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(oid == null) { null } else { getByOIDLazy(oid) })
    }

    static public func getByOIDX9(oid: ASN1ObjectIdentifier): X9ECParameters {
    let holder: X9ECParametersHolder = getByOIDLazy(oid)
    return (if(holder == null) { null } else { holder.getParameters() })
    }

    static public func getByOIDLazy(oid: ASN1ObjectIdentifier): X9ECParametersHolder {
    return (curves[oid] as X9ECParametersHolder)
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    return (objIds[name] as ASN1ObjectIdentifier)
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    return (names[oid] as String)
    }

    static public func getNames(): Enumeration {
    return names.elements()
    }

}