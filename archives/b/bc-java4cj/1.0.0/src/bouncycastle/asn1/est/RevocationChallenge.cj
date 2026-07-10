// RevocationChallenge.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.RevocationChallenge
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::DirectoryString

class RevocationChallenge {

    static public func getInstance(obj: Any): RevocationChallenge {
    if (obj == null || obj instanceof RevocationChallenge)        {
            return (RevocationChallenge) {
        obj
    }
    return new RevocationChallenge(DirectoryString.getInstance(obj))
    }

    static public func fromAttribute(attribute: Attribute): RevocationChallenge {
    return attribute, PKCSObjectIdentifiers.id_aa_revocationChallenge |> extractValue |> getInstance
    }

    public func getAttrType(): ASN1ObjectIdentifier {
    return PKCSObjectIdentifiers.id_aa_revocationChallenge
    }

}