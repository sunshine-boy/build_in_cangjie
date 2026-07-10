// CSRChallengeAttribute.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.CSRChallengeAttribute
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::x500::DirectoryString

class picks {

    static public func checkLength(len: Int64) {
    if (len < 1 || len > MAX_LENGTH)        {
            throw new IllegalArgumentException("length must be in 1.." + MAX_LENGTH + ", got " + len) {
    }
    }

    static public func chooseEncoding(s: String): DirectoryString {
    if (ASN1PrintableString.isPrintableString(s))        {
            return DirectoryString.getInstance(new DERPrintableString(s)) {
    }
    return DirectoryString(s)
    }

    public func getValue(): DirectoryString {
    return value
    }

    public func getString(): String {
    return value.getString()
    }

    public func toAttribute(): Attribute {
    return new Attribute(getAttrType(), new DERSet(value))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value.toASN1Primitive()
    }

}