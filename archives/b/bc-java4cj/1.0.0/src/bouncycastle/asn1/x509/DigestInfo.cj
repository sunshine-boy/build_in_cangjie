// DigestInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.DigestInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::collection

class DigestInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): DigestInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getAlgorithmId(): AlgorithmIdentifier {
    return algId
    }

    public func getDigest(): Array<Int8> {
    return Arrays.clone(digest)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(algId, new DEROctetString(digest))
    }

}