// DataGroupHash.cj — 自动翻译
// 源: org.bouncycastle.asn1.icao.DataGroupHash
// 模块: bouncycastle::asn1::icao

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class DataGroupHash {

    static public func getInstance(obj: Any): DataGroupHash {
    if (obj instanceof DataGroupHash)        {
            return (DataGroupHash) {
        obj
    }
    else if (obj != null)        {
            return new DataGroupHash(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getDataGroupNumber(): Int64 {
    return dataGroupNumber.intValueExact()
    }

    public func getDataGroupHashValue(): ASN1OctetString {
    return dataGroupHashValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(dataGroupNumber, dataGroupHashValue)
    }

}