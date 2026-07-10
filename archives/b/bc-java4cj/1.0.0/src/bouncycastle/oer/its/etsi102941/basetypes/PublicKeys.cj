// PublicKeys.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.basetypes.PublicKeys
// 模块: bouncycastle::oer::its::etsi102941::basetypes

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey

class PublicKeys {

    static public func getInstance(o: Any): PublicKeys {
    if (o instanceof PublicKeys)        {
            return (PublicKeys) {
        o
    }
    if (o != null)        {
            return new PublicKeys(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVerificationKey(): PublicVerificationKey {
    return verificationKey
    }

    public func getEncryptionKey(): PublicEncryptionKey {
    return encryptionKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(verificationKey, OEROptional.getInstance(encryptionKey))
    }

}