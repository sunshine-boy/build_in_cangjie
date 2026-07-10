// PendInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.PendInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class PendInfo {

    static public func getInstance(o: Any): PendInfo {
    if (o instanceof PendInfo)        {
            return (PendInfo) {
        o
    }
    if (o != null)        {
            return new PendInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new DEROctetString(pendToken), pendTime)
    }

    public func getPendToken(): Array<Int8> {
    return Arrays.clone(pendToken)
    }

    public func getPendTime(): ASN1GeneralizedTime {
    return pendTime
    }

}