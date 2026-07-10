// ExtendedFailInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.ExtendedFailInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ExtendedFailInfo {

    static public func getInstance(obj: Any): ExtendedFailInfo {
    if (obj instanceof ExtendedFailInfo)        {
            return (ExtendedFailInfo) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Encodable asn1Value = ((ASN1Encodable)obj).toASN1Primitive();
            if (asn1Value instanceof ASN1Sequence)
            {
                return new ExtendedFailInfo(
                    (ASN1Sequence)asn1Value) {
        ;
            }
    }
    else if (obj instanceof byte[])        {
            return getInstance(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(failInfoOID, failInfoValue)
    }

    public func getFailInfoOID(): ASN1ObjectIdentifier {
    return failInfoOID
    }

    public func getFailInfoValue(): ASN1Encodable {
    return failInfoValue
    }

}