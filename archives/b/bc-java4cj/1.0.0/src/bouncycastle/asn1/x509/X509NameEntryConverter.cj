// X509NameEntryConverter.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509NameEntryConverter
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::util::encoders::Hex
use std::io

class X509DirEntryConverter {

    public func getConvertedValue(oid: *         ASN1ObjectIdentifier, value: *         String): ASN1Primitive {
    // if (str.length() != 0 &amp;&amp; str.charAt(0) == '#') *         {
 *             return convertHexEncoded(str, 1);
 *         }
    // if (oid.equals(EmailAddress)) *         {
 *             return new DERIA5String(str);
 *         }
    // else if (canBePrintable(str)) *         {
 *             return new DERPrintableString(str);
 *         }
    // else if (canBeUTF8(str)) *         {
 *             return new DERUTF8String(str);
 *         }
    // else *         {
 *             return new DERBMPString(str);
 *         }
    // 
    }

    public func convertHexEncoded(str: String, off: Int64): ASN1Primitive {
    return ASN1Primitive.fromByteArray(Hex.decodeStrict(str, off, str.size - off))
    }

    public func canBePrintable(str: String): Bool {
    return ASN1PrintableString.isPrintableString(str)
    }

}