// EcdsaP384Signature.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EcdsaP384Signature
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::its::ItsUtils
use bouncycastle::util::Arrays

class EcdsaP384Signature {

    static public func getInstance(object: Any): EcdsaP384Signature {
    if (object instanceof EcdsaP384Signature)        {
            return (EcdsaP384Signature) {
        object
    }
    if (object != null)        {
            return new EcdsaP384Signature(ASN1Sequence.getInstance(object)) {
    }
    return null
    }

    public func getRSig(): EccP384CurvePoint {
    return rSig
    }

    public func getSSig(): ASN1OctetString {
    return sSig
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(rSig, sSig)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRSig(rSig: EccP384CurvePoint): Builder {
    this.rSig = rSig
    return this
    }

    public func setSSig(sSig: ASN1OctetString): Builder {
    this.sSig = sSig
    return this
    }

    public func createEcdsaP384Signature(): EcdsaP384Signature {
    return EcdsaP384Signature(rSig, sSig)
    }

}