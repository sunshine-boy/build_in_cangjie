// CertHash.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.ocsp.CertHash
// 模块: bouncycastle::asn1::isismtt::ocsp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class CertHash {

    static public func getInstance(obj: Any): CertHash {
    if (obj == null || obj instanceof CertHash)        {
            return (CertHash) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new CertHash((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getCertificateHash(): Array<Int8> {
    return Arrays.clone(certificateHash)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(hashAlgorithm, new DEROctetString(certificateHash))
    }

}