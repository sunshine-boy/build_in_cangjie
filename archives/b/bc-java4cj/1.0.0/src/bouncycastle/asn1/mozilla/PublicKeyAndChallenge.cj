// PublicKeyAndChallenge.cj — 自动翻译
// 源: org.bouncycastle.asn1.mozilla.PublicKeyAndChallenge
// 模块: bouncycastle::asn1::mozilla

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::x509::SubjectPublicKeyInfo

class PublicKeyAndChallenge {

    static public func getInstance(obj: Any): PublicKeyAndChallenge {
    if (obj instanceof PublicKeyAndChallenge)        {
            return (PublicKeyAndChallenge) {
        obj
    }
    else if (obj != null)        {
            return new PublicKeyAndChallenge(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return pkacSeq
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return spki
    }

    public func getChallenge(): DERIA5String {
    return (if((null == challenge || challenge is DERIA5String)) { (challenge as DERIA5String) } else { new DERIA5String(challenge.getString(), false) })
    }

    public func getChallengeIA5(): ASN1IA5String {
    return challenge
    }

}