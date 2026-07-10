// TeleTrusTNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves
// 模块: bouncycastle::asn1::teletrust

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

class TeleTrusTNamedCurves {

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
    let n: BigInt = fromHex("E95E4A5F737059DC60DF5991D45029409E60FC09")
    let h: BigInt = 1
    return configureCurve(new ECCurve.Fp(                fromHex("E95E4A5F737059DC60DFC7AD95B3D8139515620F"), // q                fromHex("340E7BE2A280EB74E2BE61BADA745D97E8F7C300"), // a                fromHex("1E589A8595423412134FAA2DBDEC95C8D8675E58"), // b                n, h, true))
    }

    public func createParameters(): X9ECParameters {
    var S: Array<Int8>? = null
    let curve: ECCurve = getCurve()
    let G: X9ECPoint = configureBasepoint(curve,                "04BED5AF16EA3F6A4F62938C4631EB5AF7BDBCDBC31667CB477A1A8EC338F94741669C976316DA6321")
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
    // we need to use names so we get the mixed case names.
    return names.elements()
    }

}