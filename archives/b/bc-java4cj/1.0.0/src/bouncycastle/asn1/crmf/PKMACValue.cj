// PKMACValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.PKMACValue
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::CMPObjectIdentifiers
use bouncycastle::asn1::cmp::PBMParameter
use bouncycastle::asn1::x509::AlgorithmIdentifier

class PKMACValue {

    static public func getInstance(o: Any): PKMACValue {
    if (o instanceof PKMACValue)        {
            return (PKMACValue) {
        o
    }
    if (o != null)        {
            return new PKMACValue(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getAlgId(): AlgorithmIdentifier {
    return algId
    }

    public func getValue(): ASN1BitString {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algId, value)
    }

}