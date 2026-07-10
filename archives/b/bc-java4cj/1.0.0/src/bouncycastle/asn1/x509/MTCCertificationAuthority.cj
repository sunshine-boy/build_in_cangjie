// MTCCertificationAuthority.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.MTCCertificationAuthority
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::math

class MTCCertificationAuthority {

    static public func getInstance(obj: Any): MTCCertificationAuthority {
    if (obj instanceof MTCCertificationAuthority)        {
            return (MTCCertificationAuthority) {
        obj
    }
    if (obj != null)        {
            return new MTCCertificationAuthority(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getLogHash(): AlgorithmIdentifier {
    return logHash
    }

    public func getSigAlg(): AlgorithmIdentifier {
    return sigAlg
    }

    public func getMinSerial(): BigInt {
    return minSerial
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(logHash)
    v.append(sigAlg)
    v.append(new ASN1Integer(minSerial))
    return DERSequence(v)
    }

}