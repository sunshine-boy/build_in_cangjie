// ANSSINamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.anssi.ANSSINamedCurves
// 模块: bouncycastle::asn1::anssi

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

class ANSSINamedCurves {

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
    let p: BigInt = fromHex("F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C03")
    let a: BigInt = fromHex("F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C00")
    let b: BigInt = fromHex("EE353FCA5428A9300D4ABA754A44C00FDFEC0C9AE4B1A1803075ED967B7BB73F")
    let n: BigInt = fromHex("F1FD178C0B3AD58F10126DE8CE42435B53DC67E140D2BF941FFDD459C6D655E1")
    let h: BigInt = 1
    return configureCurve(new ECCurve.Fp(p, a, b, n, h, true))
    }

    public func createParameters(): X9ECParameters {
    var S: Array<Int8>? = null
    let curve: ECCurve = createCurve()
    let G: X9ECPoint = configureBasepoint(curve,                "04B6B3D4C356C139EB31183D4749D423958C27D2DCAF98B70164C97A2DD98F5CFF6142E0F7C8B204911F9271F0F3ECEF8C2701C307E8E4C9E183115A1554062CFB")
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