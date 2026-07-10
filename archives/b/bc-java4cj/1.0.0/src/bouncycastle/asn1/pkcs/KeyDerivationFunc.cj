// KeyDerivationFunc.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.KeyDerivationFunc
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class KeyDerivationFunc {

    static public func getInstance(obj: Any): KeyDerivationFunc {
    if (obj instanceof KeyDerivationFunc)        {
            return (KeyDerivationFunc) {
        obj
    }
    else if (obj != null)        {
            return new KeyDerivationFunc(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getAlgorithm(): ASN1ObjectIdentifier {
    return algId.getAlgorithm()
    }

    public func getParameters(): ASN1Encodable {
    return algId.getParameters()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return algId.toASN1Primitive()
    }

}