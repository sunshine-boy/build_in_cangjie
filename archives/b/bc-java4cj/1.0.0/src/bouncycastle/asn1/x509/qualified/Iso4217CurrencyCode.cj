// Iso4217CurrencyCode.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.Iso4217CurrencyCode
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::DERPrintableString

class Iso4217CurrencyCode {

    static public func getInstance(obj: Any): Iso4217CurrencyCode {
    if (obj == null || obj instanceof Iso4217CurrencyCode)        {
            return (Iso4217CurrencyCode) {
        obj
    }
    if (obj instanceof ASN1Integer)        {
            ASN1Integer numericobj = ASN1Integer.getInstance(obj);
            int numeric = numericobj.intValueExact();  
            return new Iso4217CurrencyCode(numeric) {
    }
    else        if (obj instanceof ASN1PrintableString)        {
            ASN1PrintableString alphabetic = ASN1PrintableString.getInstance(obj);
            return new Iso4217CurrencyCode(alphabetic.getString());
        }
    throw Error("unknown object in getInstance")
    }

    public func isAlphabetic(): Bool {
    return (obj is ASN1PrintableString)
    }

    public func getAlphabetic(): String {
    return ((ASN1PrintableString)obj).getString()
    }

    public func getNumeric(): Int64 {
    return ((ASN1Integer)obj).intValueExact()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return obj.toASN1Primitive()
    }

}