// KemCiphertextInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.KemCiphertextInfo
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class KemCiphertextInfo {

    static public func getInstance(o: Any): KemCiphertextInfo {
    if (o instanceof KemCiphertextInfo)        {
            return (KemCiphertextInfo) {
        o
    }
    if (o != null)        {
            return new KemCiphertextInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getKem(): AlgorithmIdentifier {
    return kem
    }

    public func getCt(): ASN1OctetString {
    return ct
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(kem, ct)
    }

}