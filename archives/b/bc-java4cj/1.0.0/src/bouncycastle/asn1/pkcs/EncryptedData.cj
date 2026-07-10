// EncryptedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.EncryptedData
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class EncryptedData {

    static public func getInstance(obj: Any): EncryptedData {
    if (obj instanceof EncryptedData)         {
             return (EncryptedData) {
        obj
    }
    if (obj != null)         {
             return new EncryptedData(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return ASN1ObjectIdentifier.getInstance(data.getObjectAt(0))
    }

    public func getEncryptionAlgorithm(): AlgorithmIdentifier {
    return AlgorithmIdentifier.getInstance(data.getObjectAt(1))
    }

    public func getContent(): ASN1OctetString {
    if (data.size == 3)        {
            ASN1TaggedObject o = ASN1TaggedObject.getInstance(data.getObjectAt(2));

            return ASN1OctetString.getInstance(o, false) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return BERSequence(ASN1Integer.ZERO, data)
    }

}