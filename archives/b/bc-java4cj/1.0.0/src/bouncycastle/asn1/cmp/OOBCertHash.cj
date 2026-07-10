// OOBCertHash.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.OOBCertHash
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::CertId
use bouncycastle::asn1::x509::AlgorithmIdentifier

class OOBCertHash {

    static public func getInstance(o: Any): OOBCertHash {
    if (o instanceof OOBCertHash)        {
            return (OOBCertHash) {
        o
    }
    if (o != null)        {
            return new OOBCertHash(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHashAlg(): AlgorithmIdentifier {
    return hashAlg
    }

    public func getCertId(): CertId {
    return certId
    }

    public func getHashVal(): ASN1BitString {
    return hashVal
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    addOptional(v, 0, hashAlg)
    addOptional(v, 1, certId)
    v.append(hashVal)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

}