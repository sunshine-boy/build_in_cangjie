// CustomNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.CustomNamedCurves
// 模块: bouncycastle::crypto::ec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::internal::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::WNafUtil
use bouncycastle::math::ec::custom::djb::Curve25519
use bouncycastle::math::ec::custom::gm::SM2P256V1Curve
use bouncycastle::math::ec::custom::sec::SecP128R1Curve
use bouncycastle::math::ec::custom::sec::SecP160K1Curve
use bouncycastle::math::ec::custom::sec::SecP160R1Curve
use bouncycastle::math::ec::custom::sec::SecP160R2Curve
use bouncycastle::math::ec::custom::sec::SecP192K1Curve
use bouncycastle::math::ec::custom::sec::SecP192R1Curve
use bouncycastle::math::ec::custom::sec::SecP224K1Curve
use bouncycastle::math::ec::custom::sec::SecP224R1Curve
use bouncycastle::math::ec::custom::sec::SecP256K1Curve
use bouncycastle::math::ec::custom::sec::SecP256R1Curve
use bouncycastle::math::ec::custom::sec::SecP384R1Curve
use bouncycastle::math::ec::custom::sec::SecP521R1Curve
use bouncycastle::math::ec::custom::sec::SecT113R1Curve
use bouncycastle::math::ec::custom::sec::SecT113R2Curve
use bouncycastle::math::ec::custom::sec::SecT131R1Curve
use bouncycastle::math::ec::custom::sec::SecT131R2Curve
use bouncycastle::math::ec::custom::sec::SecT163K1Curve
use bouncycastle::math::ec::custom::sec::SecT163R1Curve
use bouncycastle::math::ec::custom::sec::SecT163R2Curve
use bouncycastle::math::ec::custom::sec::SecT193R1Curve
use bouncycastle::math::ec::custom::sec::SecT193R2Curve
use bouncycastle::math::ec::custom::sec::SecT233K1Curve
use bouncycastle::math::ec::custom::sec::SecT233R1Curve
use bouncycastle::math::ec::custom::sec::SecT239K1Curve
use bouncycastle::math::ec::custom::sec::SecT283K1Curve
use bouncycastle::math::ec::custom::sec::SecT283R1Curve
use bouncycastle::math::ec::custom::sec::SecT409K1Curve
use bouncycastle::math::ec::custom::sec::SecT409R1Curve
use bouncycastle::math::ec::custom::sec::SecT571K1Curve
use bouncycastle::math::ec::custom::sec::SecT571R1Curve
use bouncycastle::math::ec::endo::GLVTypeBEndomorphism
use bouncycastle::math::ec::endo::GLVTypeBParameters
use bouncycastle::math::ec::endo::ScalarSplitParameters
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class CustomNamedCurves {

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

    public func createCurve(): ECCurve {
    return configureCurve(new Curve25519())
    }

    public func createParameters(): X9ECParameters {
    var S: Array<Int8>? = null
    let curve: ECCurve = getCurve()
    // * NOTE: Curve25519 was specified in Montgomery form. Rewriting in Weierstrass form
             * involves substitution of variables, so the base-point x coordinate is 9 + (486662 / 3).
             * 
             * The Curve25519 paper doesn't say which of the two possible y values the base
             * point has. The choice here is guided by language in the Ed25519 paper.
             * 
             * (The other possible y value is 5F51E65E475F794B1FE122D388B72EB36DC2B28192839E4DD6163A5D81312C14)
    // X9ECPoint G = configureBasepoint(curve,                "042AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD245A20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9");
    return new X9ECParameters(curve, G, curve.getOrder(), curve.getCofactor(), S)
    }

    static public func getByName(name: String): X9ECParameters {
    let holder: X9ECParametersHolder = getByNameLazy(name)
    return (if(holder == null) { null } else { holder.getParameters() })
    }

    static public func getByNameLazy(name: String): X9ECParametersHolder {
    return (nameToCurve[Strings.toLowerCase(name]) as X9ECParametersHolder)
    }

    static public func getByOID(oid: ASN1ObjectIdentifier): X9ECParameters {
    let holder: X9ECParametersHolder = getByOIDLazy(oid)
    return (if(holder == null) { null } else { holder.getParameters() })
    }

    static public func getByOIDLazy(oid: ASN1ObjectIdentifier): X9ECParametersHolder {
    return (oidToCurve[oid] as X9ECParametersHolder)
    }

    static public func getOID(name: String): ASN1ObjectIdentifier {
    return (nameToOID[Strings.toLowerCase(name]) as ASN1ObjectIdentifier)
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    return (oidToName[oid] as String)
    }

    static public func getNames(): Enumeration {
    return names.elements()
    }

}