// KemBMParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.KemBMParameter
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class KemBMParameter {

    static public func getInstance(o: Any): KemBMParameter {
    if (o instanceof KemBMParameter)        {
            return (KemBMParameter) {
        o
    }
    if (o != null)        {
            return new KemBMParameter(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getKdf(): AlgorithmIdentifier {
    return kdf
    }

    public func getLen(): ASN1Integer {
    return len
    }

    public func getMac(): AlgorithmIdentifier {
    return mac
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(kdf)
    v.append(len)
    v.append(mac)
    return DERSequence(v)
    }

}