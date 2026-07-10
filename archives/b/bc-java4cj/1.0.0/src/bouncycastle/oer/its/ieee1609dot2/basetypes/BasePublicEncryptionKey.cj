// BasePublicEncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.BasePublicEncryptionKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class BasePublicEncryptionKey {

    static public func getInstance(objectAt: Any): BasePublicEncryptionKey {
    if (objectAt instanceof BasePublicEncryptionKey)        {
            return (BasePublicEncryptionKey) {
        objectAt
    }
    if (objectAt != null)        {
            return new BasePublicEncryptionKey(ASN1TaggedObject.getContextInstance(objectAt)) {
    }
    return null
    }

    static public func eciesNistP256(point: EccP256CurvePoint): BasePublicEncryptionKey {
    return BasePublicEncryptionKey(eciesNistP256, point)
    }

    static public func eciesBrainpoolP256r1(point: EccP256CurvePoint): BasePublicEncryptionKey {
    return BasePublicEncryptionKey(eciesBrainpoolP256r1, point)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getBasePublicEncryptionKey(): ASN1Encodable {
    return basePublicEncryptionKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, basePublicEncryptionKey)
    }

    public func setChoice(choice: Int64): Builder {
    this.choice = choice
    return this
    }

    public func setValue(value: EccCurvePoint): Builder {
    this.value = value
    return this
    }

    public func createBasePublicEncryptionKey(): BasePublicEncryptionKey {
    return BasePublicEncryptionKey(choice, value)
    }

}