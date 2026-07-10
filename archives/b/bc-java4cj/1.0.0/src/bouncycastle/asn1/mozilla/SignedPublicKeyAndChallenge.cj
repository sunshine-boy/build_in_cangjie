// SignedPublicKeyAndChallenge.cj — 自动翻译
// 源: org.bouncycastle.asn1.mozilla.SignedPublicKeyAndChallenge
// 模块: bouncycastle::asn1::mozilla

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class SignedPublicKeyAndChallenge {

    static public func getInstance(obj: Any): SignedPublicKeyAndChallenge {
    if (obj instanceof SignedPublicKeyAndChallenge)        {
            return (SignedPublicKeyAndChallenge) {
        obj
    }
    else if (obj != null)        {
            return new SignedPublicKeyAndChallenge(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return pkacSeq
    }

    public func getPublicKeyAndChallenge(): PublicKeyAndChallenge {
    return pubKeyAndChal
    }

    public func getSignatureAlgorithm(): AlgorithmIdentifier {
    return AlgorithmIdentifier.getInstance(pkacSeq.getObjectAt(1))
    }

    public func getSignature(): ASN1BitString {
    return ASN1BitString.getInstance(pkacSeq.getObjectAt(2))
    }

}