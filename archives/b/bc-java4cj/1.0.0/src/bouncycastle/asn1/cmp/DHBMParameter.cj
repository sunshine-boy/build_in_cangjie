// DHBMParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.DHBMParameter
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class DHBMParameter {

    static public func getInstance(o: Any): DHBMParameter {
    if (o instanceof DHBMParameter)        {
            return (DHBMParameter) {
        o
    }
    if (o != null)        {
            return new DHBMParameter(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getOwf(): AlgorithmIdentifier {
    return owf
    }

    public func getMac(): AlgorithmIdentifier {
    return mac
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(owf, mac)
    }

}