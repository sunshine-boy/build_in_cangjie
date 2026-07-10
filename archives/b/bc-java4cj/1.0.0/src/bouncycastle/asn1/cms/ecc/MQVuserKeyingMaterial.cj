// MQVuserKeyingMaterial.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.ecc.MQVuserKeyingMaterial
// 模块: bouncycastle::asn1::cms::ecc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::OriginatorPublicKey

class MQVuserKeyingMaterial {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): MQVuserKeyingMaterial {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getEphemeralPublicKey(): OriginatorPublicKey {
    return ephemeralPublicKey
    }

    public func getAddedukm(): ASN1OctetString {
    return addedukm
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(ephemeralPublicKey)
    if (addedukm != null)        {
            v.append(new DERTaggedObject(true, 0, addedukm)) {
    }
    return DERSequence(v)
    }

}