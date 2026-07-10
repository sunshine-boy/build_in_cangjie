// SecretKeyData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.SecretKeyData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class SecretKeyData {

    static public func getInstance(o: Any): SecretKeyData {
    if (o instanceof SecretKeyData)        {
            return (SecretKeyData) {
        o
    }
    else if (o != null)        {
            return new SecretKeyData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getKeyBytes(): Array<Int8> {
    return Arrays.clone(keyBytes.getOctets())
    }

    public func getKeyAlgorithm(): ASN1ObjectIdentifier {
    return keyAlgorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(keyAlgorithm, keyBytes)
    }

}