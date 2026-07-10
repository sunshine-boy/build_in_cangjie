// GenericHybridParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.GenericHybridParameters
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class GenericHybridParameters {

    static public func getInstance(o: Any): GenericHybridParameters {
    if (o instanceof GenericHybridParameters)        {
            return (GenericHybridParameters) {
        o
    }
    else if (o != null)        {
            return new GenericHybridParameters(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getDem(): AlgorithmIdentifier {
    return dem
    }

    public func getKem(): AlgorithmIdentifier {
    return kem
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(kem, dem)
    }

}