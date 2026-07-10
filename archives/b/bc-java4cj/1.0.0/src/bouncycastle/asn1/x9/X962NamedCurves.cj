// X962NamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X962NamedCurves
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::WNafUtil
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class X962NamedCurves {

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
    let n: BigInt = fromHex("ffffffffffffffffffffffff99def836146bc9b1b4d22831")
    let h: BigInt = 1
    return configureCurve(new ECCurve.Fp(                fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF"),                fromHex("fffffffffffffffffffffffffffffffefffffffffffffffc"),                fromHex("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1"),                n, h, true))
    }

    public func createParameters(): X9ECParameters {
    let S: Array<Int8> = Hex.decodeStrict("3045AE6FC8422f64ED579528D38120EAE12196D5")
    let curve: ECCurve = getCurve()
    let G: X9ECPoint = configureBasepoint(curve,                "03188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012")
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
    return objIds.keys()
    }

}