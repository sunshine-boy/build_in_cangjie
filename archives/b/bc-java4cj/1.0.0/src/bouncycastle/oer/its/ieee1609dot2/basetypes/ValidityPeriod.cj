// ValidityPeriod.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.ValidityPeriod
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ValidityPeriod {

    static public func getInstance(o: Any): ValidityPeriod {
    if (o instanceof ValidityPeriod)        {
            return (ValidityPeriod) {
        o
    }
    if (o != null)        {
            return new ValidityPeriod(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getStart(): Time32 {
    return start
    }

    public func getDuration(): Duration {
    return duration
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(start, duration)
    }

    public func setStart(time32: Time32): Builder {
    this.start = time32
    return this
    }

    public func setDuration(duration: Duration): Builder {
    this.duration = duration
    return this
    }

    public func createValidityPeriod(): ValidityPeriod {
    return ValidityPeriod(start, duration)
    }

    public func toString(): String {
    return "ValidityPeriod[" +            start +            " " + duration+"]"
    }

}