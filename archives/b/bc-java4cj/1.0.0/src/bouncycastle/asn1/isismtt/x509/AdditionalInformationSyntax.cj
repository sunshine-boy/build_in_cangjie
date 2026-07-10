// AdditionalInformationSyntax.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.AdditionalInformationSyntax
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::DirectoryString

class AdditionalInformationSyntax {

    static public func getInstance(obj: Any): AdditionalInformationSyntax {
    if (obj instanceof AdditionalInformationSyntax)        {
            return (AdditionalInformationSyntax) {
        obj
    }
    if (obj != null)        {
            return new AdditionalInformationSyntax(DirectoryString.getInstance(obj)) {
    }
    return null
    }

    public func getInformation(): DirectoryString {
    return information
    }

    public func toASN1Primitive(): ASN1Primitive {
    return information.toASN1Primitive()
    }

}