// EncryptedObjectStoreData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.EncryptedObjectStoreData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class EncryptedObjectStoreData {

    static public func getInstance(o: Any): EncryptedObjectStoreData {
    if (o instanceof EncryptedObjectStoreData)        {
            return (EncryptedObjectStoreData) {
        o
    }
    else if (o != null)        {
            return new EncryptedObjectStoreData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getEncryptedContent(): ASN1OctetString {
    return encryptedContent
    }

    public func getEncryptionAlgorithm(): AlgorithmIdentifier {
    return encryptionAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(encryptionAlgorithm, encryptedContent)
    }

}