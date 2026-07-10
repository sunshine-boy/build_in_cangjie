// X509DefaultEntryConverter.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509DefaultEntryConverter
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERGeneralizedTime
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::x500::style::BCStyle
use std::io

class X509DefaultEntryConverter {

    public func getConvertedValue(oid: ASN1ObjectIdentifier, value: String): ASN1Primitive {
    if (value.size != 0 && value[0] == '#')        {
            try
            {
                return convertHexEncoded(value, 1);
            }
            catch (IOException e)
            {
                throw new RuntimeException("can't recode value for oid " + oid.getId()) {
        ;
            }
    }
    else        {
            if (value.size != 0 && value[0] == '\\')
            {
                value = value.slice(1);
            }
            if (oid == BCStyle.EmailAddress || oid == BCStyle.DC)
            {
                return new DERIA5String(value);
            }
            else if (oid == BCStyle.DATE_OF_BIRTH)  // accept time string as well as # (for compatibility)
            {
                return new DERGeneralizedTime(value);
            }
            else if (oid == BCStyle.C || oid == BCStyle.SERIALNUMBER || oid == BCStyle.DN_QUALIFIER
                || oid == BCStyle.TELEPHONE_NUMBER)
            {
                 return new DERPrintableString(value);
            }
        }
    return DERUTF8String(value)
    }

}