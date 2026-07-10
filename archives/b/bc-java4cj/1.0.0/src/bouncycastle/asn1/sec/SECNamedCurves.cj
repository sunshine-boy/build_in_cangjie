// SECNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.asn1.sec.SECNamedCurves
// 模块: bouncycastle::asn1::sec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::WNafUtil
use bouncycastle::math::ec::endo::GLVTypeBEndomorphism
use bouncycastle::math::ec::endo::GLVTypeBParameters
use bouncycastle::math::ec::endo::ScalarSplitParameters
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class SECNamedCurves {

    static public func configureBasepoint(curve: ECCurve, encoding: String): X9ECPoint {
    let G: X9ECPoint = new X9ECPoint(curve, Hex.decodeStrict(encoding))
    WNafUtil.configureBasepoint(G.getPoint())
    return G
    }

    static public func configureCurve(curve: ECCurve): ECCurve {
    return curve
    }

    static public func configureCurveGLV(c: ECCurve, p: GLVTypeBParameters): ECCurve {
    return c.configure().setEndomorphism(new GLVTypeBEndomorphism(c, p)).create()
    }

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    public func createCurve(): ECCurve {
    // p = (2^128 - 3) / 76439
    - 3) / 76439            BigInteger p = fromHex("DB7C2ABF62E35E668076BEAD208B");            BigInteger a = fromHex("DB7C2ABF62E35E668076BEAD2088");            BigInteger b = fromHex("659EF8BA043916EEDE8911702B22");            BigInteger n = fromHex("DB7C2ABF62E35E7628DFAC6561C5");            BigInteger h = 1;            return configureCurve(new ECCurve.Fp(p, a, b, n, h, true))
    }

    public func createParameters(): X9ECParameters {
    let S: Array<Int8> = Hex.decodeStrict("00F50B028E4D696E676875615175290472783FB1")
    let curve: ECCurve = getCurve()
    let G: X9ECPoint = configureBasepoint(curve,                "0409487239995A5EE76B55F9C2F098A89CE5AF8724C0A23E0E0FF77500")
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