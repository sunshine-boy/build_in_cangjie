// ECCCMSSharedInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.ecc.ECCCMSSharedInfo
// 模块: bouncycastle::asn1::cms::ecc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class ECCCMSSharedInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): ECCCMSSharedInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(keyInfo)
    if (entityUInfo != null)        {
            v.append(new DERTaggedObject(true, 0, new DEROctetString(entityUInfo))) {
    }
    v.append(new DERTaggedObject(true, 2, new DEROctetString(suppPubInfo)))
    return DERSequence(v)
    }

}