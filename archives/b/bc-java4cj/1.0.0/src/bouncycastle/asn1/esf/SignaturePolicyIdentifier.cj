// SignaturePolicyIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SignaturePolicyIdentifier
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERNull

class SignaturePolicyIdentifier {

    static public func getInstance(obj: Any): SignaturePolicyIdentifier {
    if (obj instanceof SignaturePolicyIdentifier)        {
            return (SignaturePolicyIdentifier) {
        obj
    }
    else if (obj instanceof ASN1Null || hasEncodedTagValue(obj, BERTags.NULL))        {
            return new SignaturePolicyIdentifier();
        }
    else if (obj != null)        {
            return new SignaturePolicyIdentifier(SignaturePolicyId.getInstance(obj));
        }
    return null
    }

    public func getSignaturePolicyId(): SignaturePolicyId {
    return signaturePolicyId
    }

    public func isSignaturePolicyImplied(): Bool {
    return isSignaturePolicyImplied
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (isSignaturePolicyImplied) {
        return DERNull.INSTANCE
    }
    else        {
            return signaturePolicyId.toASN1Primitive();
        }
    }

}