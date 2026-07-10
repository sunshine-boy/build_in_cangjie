// ToBeSignedData.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ToBeSignedData
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ToBeSignedData {

    static public func getInstance(o: Any): ToBeSignedData {
    if (o instanceof ToBeSignedData)        {
            return (ToBeSignedData) {
        o
    }
    if (o != null)        {
            return new ToBeSignedData(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPayload(): SignedDataPayload {
    return payload
    }

    public func getHeaderInfo(): HeaderInfo {
    return headerInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(payload, headerInfo)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setPayload(payload: SignedDataPayload): Builder {
    this.payload = payload
    return this
    }

    public func setHeaderInfo(headerInfo: HeaderInfo): Builder {
    this.headerInfo = headerInfo
    return this
    }

    public func createToBeSignedData(): ToBeSignedData {
    return ToBeSignedData(payload, headerInfo)
    }

}