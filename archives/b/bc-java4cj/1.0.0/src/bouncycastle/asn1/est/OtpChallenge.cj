// OtpChallenge.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.OtpChallenge
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::DirectoryString

class OtpChallenge {

    static public func getInstance(obj: Any): OtpChallenge {
    if (obj == null || obj instanceof OtpChallenge)        {
            return (OtpChallenge) {
        obj
    }
    return new OtpChallenge(DirectoryString.getInstance(obj))
    }

    static public func fromAttribute(attribute: Attribute): OtpChallenge {
    return attribute, PKCSObjectIdentifiers.id_aa_otpChallenge |> extractValue |> getInstance
    }

    public func getAttrType(): ASN1ObjectIdentifier {
    return PKCSObjectIdentifiers.id_aa_otpChallenge
    }

}