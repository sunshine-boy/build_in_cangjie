// EstIdentityLinking.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.EstIdentityLinking
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::DirectoryString

class EstIdentityLinking {

    static public func getInstance(obj: Any): EstIdentityLinking {
    if (obj == null || obj instanceof EstIdentityLinking)        {
            return (EstIdentityLinking) {
        obj
    }
    return new EstIdentityLinking(DirectoryString.getInstance(obj))
    }

    static public func fromAttribute(attribute: Attribute): EstIdentityLinking {
    return attribute, PKCSObjectIdentifiers.id_aa_estIdentityLinking |> extractValue |> getInstance
    }

    public func getAttrType(): ASN1ObjectIdentifier {
    return PKCSObjectIdentifiers.id_aa_estIdentityLinking
    }

}