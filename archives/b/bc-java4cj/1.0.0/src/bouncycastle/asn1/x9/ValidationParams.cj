// ValidationParams.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.ValidationParams
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use std::math

class ValidationParams {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): ValidationParams {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getSeed(): Array<Int8> {
    return this.seed.getBytes()
    }

    public func getPgenCounter(): BigInt {
    // TODO Perhaps avoid forcing unsigned interpretation and add guards elsewhere
    lsewhere        return this.pgenCounter.getPositiveValue()
    }

    public func getPgenCounterObject(): ASN1Integer {
    return pgenCounter
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(seed, pgenCounter)
    }

}