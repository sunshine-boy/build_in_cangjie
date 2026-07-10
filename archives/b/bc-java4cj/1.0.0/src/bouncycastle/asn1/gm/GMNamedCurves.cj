// GMNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.gm.GMNamedCurves
// 模块: bouncycastle::asn1::gm

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class GMNamedCurves {

    static public func configureBasepoint(curve: ECCurve, encoding: String): X9ECPoint {
    let G: X9ECPoint = new X9ECPoint(curve, Hex.decodeStrict(encoding))
    WNafUtil.configureBasepoint(G.getPoint())
    return G
    }

    static public func configureCurve(curve: ECCurve): ECCurve {
    return curve
    }

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    public func createCurve(): ECCurve {
    let p: BigInt = fromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF")
    let a: BigInt = fromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC")
    let b: BigInt = fromHex("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93")
    let n: BigInt = fromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123")
    let h: BigInt = 1
    return configureCurve(new ECCurve.Fp(p, a, b, n, h, true))
    }

    public func createParameters(): X9ECParameters {
    var S: Array<Int8>? = null
    let curve: ECCurve = getCurve()
    let G: X9ECPoint = configureBasepoint(curve,                "0432C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0")
    return new X9ECParameters(curve, G, curve.getOrder(), curve.getCofactor(), S)
    }

    static public func getByName(name: String): X9ECParameters {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(oid == null) { null } else { getByOID(oid) })
    }

    static public func getByNameLazy(name: String): X9ECParametersHolder {
    let oid: ASN1ObjectIdentifier = getOID(name)
    return (if(oid == null) { null } else { getByOIDLazy(oid) })
    }

    static public func getByOID(oid: ASN1ObjectIdentifier): X9ECParameters {
    let holder: X9ECParametersHolder = getByOIDLazy(oid)
    return (if(holder == null) { null } else { holder.getParameters() })
    }

    static public func getByOIDLazy(oid: ASN1ObjectIdentifier): X9ECParametersHolder {
    return (curves[oid] as X9ECParametersHolder)
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    return (objIds[Strings.toLowerCase(name]) as ASN1ObjectIdentifier)
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    return (names[oid] as String)
    }

    static public func getNames(): Enumeration {
    return names.elements()
    }

}