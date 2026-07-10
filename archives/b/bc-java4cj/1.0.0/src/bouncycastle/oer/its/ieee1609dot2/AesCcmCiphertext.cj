// AesCcmCiphertext.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.AesCcmCiphertext
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::its::ItsUtils
use bouncycastle::util::Arrays
use std::collection

class AesCcmCiphertext {

    static public func getInstance(o: Any): AesCcmCiphertext {
    if (o instanceof AesCcmCiphertext)        {
            return (AesCcmCiphertext) {
        o
    }
    if (o != null)        {
            return new AesCcmCiphertext(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getNonce(): ASN1OctetString {
    return nonce
    }

    public func getCcmCiphertext(): Opaque {
    return ccmCiphertext
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(nonce, ccmCiphertext)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setNonce(nonce: ASN1OctetString): Builder {
    this.nonce = nonce
    return this
    }

    public func setCcmCiphertext(opaque: Opaque): Builder {
    this.opaque = opaque
    return this
    }

    public func createAesCcmCiphertext(): AesCcmCiphertext {
    return AesCcmCiphertext(nonce, opaque)
    }

}