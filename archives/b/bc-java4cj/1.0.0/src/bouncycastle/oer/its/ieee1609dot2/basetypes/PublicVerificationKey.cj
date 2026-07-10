// PublicVerificationKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.PublicVerificationKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject

class PublicVerificationKey {

    static public func ecdsaNistP256(point: EccP256CurvePoint): PublicVerificationKey {
    return PublicVerificationKey(ecdsaNistP256, point)
    }

    static public func ecdsaBrainpoolP256r1(point: EccP256CurvePoint): PublicVerificationKey {
    return PublicVerificationKey(ecdsaBrainpoolP256r1, point)
    }

    static public func ecdsaBrainpoolP384r1(point: EccP384CurvePoint): PublicVerificationKey {
    return PublicVerificationKey(ecdsaBrainpoolP384r1, point)
    }

    static public func getInstance(object: Any): PublicVerificationKey {
    if (object instanceof PublicVerificationKey)        {
            return (PublicVerificationKey) {
        object
    }
    if (object != null)        {
            return new PublicVerificationKey(ASN1TaggedObject.getContextInstance(object)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getPublicVerificationKey(): ASN1Encodable {
    return publicVerificationKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, publicVerificationKey)
    }

    public func setChoice(choice: Int64): Builder {
    this.choice = choice
    return this
    }

    public func setCurvePoint(curvePoint: EccCurvePoint): Builder {
    this.curvePoint = curvePoint
    return this
    }

    public func extension(value: Array<Int8>): Builder {
    this.curvePoint = new DEROctetString(value)
    return this
    }

    public func createPublicVerificationKey(): PublicVerificationKey {
    return PublicVerificationKey(choice, curvePoint)
    }

}