// EncryptedSecretKeyData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.EncryptedSecretKeyData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class EncryptedSecretKeyData {

    static public func getInstance(o: Any): EncryptedSecretKeyData {
    if (o instanceof EncryptedSecretKeyData)        {
            return (EncryptedSecretKeyData) {
        o
    }
    else if (o != null)        {
            return new EncryptedSecretKeyData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getKeyEncryptionAlgorithm(): AlgorithmIdentifier {
    return keyEncryptionAlgorithm
    }

    public func getEncryptedKeyData(): Array<Int8> {
    return Arrays.clone(encryptedKeyData.getOctets())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(keyEncryptionAlgorithm, encryptedKeyData)
    }

}