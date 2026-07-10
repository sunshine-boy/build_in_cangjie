// EcdsaP256Signature.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EcdsaP256Signature
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::its::ItsUtils
use bouncycastle::util::Arrays

class EcdsaP256Signature {

    static public func getInstance(object: Any): EcdsaP256Signature {
    if (object instanceof EcdsaP256Signature)        {
            return (EcdsaP256Signature) {
        object
    }
    if (object != null)        {
            return new EcdsaP256Signature(ASN1Sequence.getInstance(object)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getRSig(): EccP256CurvePoint {
    return rSig
    }

    public func getSSig(): ASN1OctetString {
    return sSig
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(rSig, sSig)
    }

    public func setRSig(rSig: EccP256CurvePoint): Builder {
    this.rSig = rSig
    return this
    }

    public func setSSig(sSig: Array<Int8>): Builder {
    this.sSig = new DEROctetString(Arrays.clone(sSig))
    return this
    }

    public func createEcdsaP256Signature(): EcdsaP256Signature {
    return EcdsaP256Signature(rSig, sSig)
    }

}