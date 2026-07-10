// EncryptedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.EncryptedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERTaggedObject

class EncryptedData {

    static public func getInstance(o: Any): EncryptedData {
    if (o instanceof EncryptedData)        {
            return (EncryptedData) {
        o
    }
    if (o != null)        {
            return new EncryptedData(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getEncryptedContentInfo(): EncryptedContentInfo {
    return encryptedContentInfo
    }

    public func getUnprotectedAttrs(): ASN1Set {
    return unprotectedAttrs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(version)
    v.append(encryptedContentInfo)
    if (unprotectedAttrs != null)        {
            v.append(new BERTaggedObject(false, 1, unprotectedAttrs)) {
    }
    return BERSequence(v)
    }

}