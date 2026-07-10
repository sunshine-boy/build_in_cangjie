// EciesP256EncryptedKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EciesP256EncryptedKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class EciesP256EncryptedKey {

    static public func getInstance(o: Any): EciesP256EncryptedKey {
    if (o instanceof EciesP256EncryptedKey)        {
            return (EciesP256EncryptedKey) {
        o
    }
    if (o != null)        {
            return new EciesP256EncryptedKey(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getV(): EccP256CurvePoint {
    return v
    }

    public func getC(): ASN1OctetString {
    return c
    }

    public func getT(): ASN1OctetString {
    return t
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{v, c, t}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setV(v: EccP256CurvePoint): Builder {
    this.v = v
    return this
    }

    public func setC(c: ASN1OctetString): Builder {
    this.c = c
    return this
    }

    public func setT(t: ASN1OctetString): Builder {
    this.t = t
    return this
    }

    public func createEciesP256EncryptedKey(): EciesP256EncryptedKey {
    return EciesP256EncryptedKey(v, c, t)
    }

}