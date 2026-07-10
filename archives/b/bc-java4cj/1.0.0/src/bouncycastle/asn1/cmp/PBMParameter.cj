// PBMParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PBMParameter
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class PBMParameter {

    static public func getInstance(o: Any): PBMParameter {
    if (o instanceof PBMParameter)        {
            return (PBMParameter) {
        o
    }
    if (o != null)        {
            return new PBMParameter(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSalt(): ASN1OctetString {
    return salt
    }

    public func getOwf(): AlgorithmIdentifier {
    return owf
    }

    public func getIterationCount(): ASN1Integer {
    return iterationCount
    }

    public func getMac(): AlgorithmIdentifier {
    return mac
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(salt)
    v.append(owf)
    v.append(iterationCount)
    v.append(mac)
    return DERSequence(v)
    }

}