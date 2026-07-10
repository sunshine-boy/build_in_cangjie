// IssuerIdentifier.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.IssuerIdentifier
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashAlgorithm
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class IssuerIdentifier {

    static public func sha256AndDigest(data: HashedId8): IssuerIdentifier {
    return IssuerIdentifier(sha256AndDigest, data)
    }

    static public func self(data: HashAlgorithm): IssuerIdentifier {
    return IssuerIdentifier(self, data)
    }

    static public func sha384AndDigest(data: HashedId8): IssuerIdentifier {
    return IssuerIdentifier(sha384AndDigest, data)
    }

    static public func getInstance(choice: Any): IssuerIdentifier {
    if (choice instanceof IssuerIdentifier)        {
            return (IssuerIdentifier) {
        choice
    }
    if (choice != null)        {
            return new IssuerIdentifier(ASN1TaggedObject.getContextInstance(choice)) {
    }
    return null
    }

    public func isSelf(): Bool {
    return choice == self
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getIssuerIdentifier(): ASN1Encodable {
    return issuerIdentifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, issuerIdentifier)
    }

}