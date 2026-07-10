// RsaKemParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RsaKemParameters
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::math

class RsaKemParameters {

    static public func getInstance(o: Any): RsaKemParameters {
    if (o instanceof RsaKemParameters)        {
            return (RsaKemParameters) {
        o
    }
    else if (o != null)        {
            return new RsaKemParameters(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getKeyDerivationFunction(): AlgorithmIdentifier {
    return keyDerivationFunction
    }

    public func getKeyLength(): BigInt {
    return keyLength
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(keyDerivationFunction, new ASN1Integer(keyLength))
    }

}