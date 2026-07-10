// DHValidationParms.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.DHValidationParms
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class DHValidationParms {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): DHValidationParms {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getSeed(): ASN1BitString {
    return this.seed
    }

    public func getPgenCounter(): ASN1Integer {
    return this.pgenCounter
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(seed, pgenCounter)
    }

}