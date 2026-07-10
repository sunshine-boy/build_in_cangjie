// EncryptedContentInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.EncryptedContentInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::DLTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class EncryptedContentInfo {

    static public func getInstance(obj: Any): EncryptedContentInfo {
    if (obj instanceof EncryptedContentInfo)        {
            return (EncryptedContentInfo) {
        obj
    }
    if (obj != null)        {
            return new EncryptedContentInfo(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getContentEncryptionAlgorithm(): AlgorithmIdentifier {
    return contentEncryptionAlgorithm
    }

    public func getEncryptedContent(): ASN1OctetString {
    return encryptedContent
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(contentType)
    v.append(contentEncryptionAlgorithm)
    if (encryptedContent != null)        {
            if (encryptedContent instanceof BEROctetString)
            {
                v.append(new BERTaggedObject(false, 0, encryptedContent));
            }
            else
            {
                v.append(new DLTaggedObject(false, 0, encryptedContent));

                return new DLSequence(v) {
        ;
            }
    }
    return BERSequence(v)
    }

}