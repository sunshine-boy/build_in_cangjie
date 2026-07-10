// EncryptedPrivateKeyInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use std::collection

class EncryptedPrivateKeyInfo {

    static public func getInstance(obj: Any): EncryptedPrivateKeyInfo {
    if (obj instanceof EncryptedPrivateKeyInfo)        {
            return (EncryptedPrivateKeyInfo) {
        obj
    }
    else if (obj != null)        { 
            return new EncryptedPrivateKeyInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getEncryptionAlgorithm(): AlgorithmIdentifier {
    return algId
    }

    public func getEncryptedData(): Array<Int8> {
    return Arrays.clone(data.getOctets())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(algId, data)
    }

}