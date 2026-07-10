// SignedDataPayload.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SignedDataPayload
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional

class SignedDataPayload {

    static public func getInstance(o: Any): SignedDataPayload {
    if (o instanceof SignedDataPayload)        {
            return (SignedDataPayload) {
        o
    }
    if (o != null)        {
            return new SignedDataPayload(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(OEROptional.getInstance(data), OEROptional.getInstance(extDataHash))
    }

    public func getData(): Ieee1609Dot2Data {
    return data
    }

    public func getExtDataHash(): HashedData {
    return extDataHash
    }

    public func setData(data: Ieee1609Dot2Data): Builder {
    this.data = data
    return this
    }

    public func setExtDataHash(extDataHash: HashedData): Builder {
    this.extDataHash = extDataHash
    return this
    }

    public func createSignedDataPayload(): SignedDataPayload {
    return SignedDataPayload(data, extDataHash)
    }

}