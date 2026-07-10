// SignerIdentifier.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SignerIdentifier
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class SignerIdentifier {

    static public func getInstance(src: Any): SignerIdentifier {
    if (src instanceof SignerIdentifier)        {
            return (SignerIdentifier) {
        src
    }
    if (src != null)        {
            return new SignerIdentifier(ASN1TaggedObject.getContextInstance(src)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    static public func digest(id: HashedId8): SignerIdentifier {
    return SignerIdentifier(digest, id)
    }

    static public func certificate(sequenceOfCertificate: SequenceOfCertificate): SignerIdentifier {
    return SignerIdentifier(certificate, sequenceOfCertificate)
    }

    static public func self(): SignerIdentifier {
    return SignerIdentifier(self, DERNull.INSTANCE)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, signerIdentifier)
    }

    public func getSignerIdentifier(): ASN1Encodable {
    return signerIdentifier
    }

}