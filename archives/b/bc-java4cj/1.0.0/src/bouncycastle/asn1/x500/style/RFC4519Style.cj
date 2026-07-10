// RFC4519Style.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.style.RFC4519Style
// 模块: bouncycastle::asn1::x500::style

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameStyle
use std::collection

class RFC4519Style {

    public func encodeStringValue(oid: ASN1ObjectIdentifier, value: String): ASN1Encodable {
    if (oid == dc)        {
            return new DERIA5String(value) {
    }
    else if (oid == c || oid == serialNumber || oid == dnQualifier            || oid == telephoneNumber)        {
            if (oid == c && value.size != 2)
            {
                // RFC 5280 sec. 4.1.2.4 / X.520: countryName is
                // PrintableString (SIZE (2)). CAB Forum Baseline
                // Requirements 7.1.4.2.1 narrows this to a valid ISO 3166-1
                // alpha-2 code (github #2011).
                throw new IllegalArgumentException("country code attribute "
                    + oid.getId() + " must be exactly 2 characters per ISO 3166-1 / X.520, got "
                    + value.size + ": '" + value + "'");
            }
            return new DERPrintableString(value);
        }
    else if (oid == cn && value.size > 64)        {
            // RFC 5280 sec. A.1 / X.520: commonName is DirectoryString
            // { ub-common-name } with ub-common-name = 64. OpenSSL and most
            // validators reject longer values, so reject at build time
            // rather than emit a cert that won't verify downstream.
            // Existing DER-encoded names with longer CNs still parse
            // because the parse path does not route through this method
            // (github #750).
            throw new IllegalArgumentException("commonName length "
                + value.size + " exceeds RFC 5280 ub-common-name (64): '" + value + "'");
        }

        return super.encodeStringValue(oid, value)
    }

    public func oidToDisplayName(oid: ASN1ObjectIdentifier): String {
    return (defaultSymbols[oid] as String)
    }

    public func oidToAttrNames(oid: ASN1ObjectIdentifier): Array<String> {
    return IETFUtils.findAttrNamesForOID(oid, defaultLookUp)
    }

    public func attrNameToOID(attrName: String): ASN1ObjectIdentifier {
    return IETFUtils.decodeAttrName(attrName, defaultLookUp)
    }

    public func fromString(dirName: String): Array<RDN> {
    let tmp: Array<RDN> = IETFUtils.rDNsFromString(dirName, this)
    let res: Array<RDN> = Array<RDN>(tmp.size)
    var i = 0
    while (i != tmp.size) {
        res[res.size - i - 1] = tmp[i]
        i++
    }
    return res
    }

    public func toString(name: X500Name): String {
    let buf: StringBuilder = StringBuilder()
    let first: Bool = true
    let rdns: Array<RDN> = name.getRDNs()
    var i = rdns.size - 1
    while (i >= 0) {
        if (first) {
            first = false
        }
        else            {
                buf.append(',');
            }
        IETFUtils.appendRDN(buf, rdns[i], defaultSymbols)
        i--
    }
    return buf.toString()
    }

}