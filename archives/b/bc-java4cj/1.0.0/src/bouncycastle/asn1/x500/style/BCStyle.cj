// BCStyle.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.style.BCStyle
// 模块: bouncycastle::asn1::x500::style

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameStyle
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use std::collection

class BCStyle {

    public func encodeStringValue(oid: ASN1ObjectIdentifier, value: String): ASN1Encodable {
    if (oid == EmailAddress || oid == DC)        {
            return new DERIA5String(value) {
    }
    else if (oid == DATE_OF_BIRTH)  // accept time string as well as # (for compatibility)        {
            return new ASN1GeneralizedTime(value);
        }
    else if (oid == C || oid == SERIALNUMBER || oid == DN_QUALIFIER            || oid == TELEPHONE_NUMBER || oid == JURISDICTION_C)        {
            if ((oid == C || oid == JURISDICTION_C) && value.size != 2)
            {
                // RFC 5280 sec. 4.1.2.4 / X.520: countryName is
                // PrintableString (SIZE (2)). CAB Forum Baseline
                // Requirements 7.1.4.2.1 narrows this to a valid ISO 3166-1
                // alpha-2 code. Reject obvious-wrong-length input at
                // build time rather than encode a non-spec value that
                // will be rejected downstream (github #2011).
                throw new IllegalArgumentException("country code attribute "
                    + oid.getId() + " must be exactly 2 characters per ISO 3166-1 / X.520, got "
                    + value.size + ": '" + value + "'");
            }
            return new DERPrintableString(value);
        }
    else if (oid == CN && value.size > 64)        {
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
    return IETFUtils.rDNsFromString(dirName, this)
    }

    public func toString(name: X500Name): String {
    let buf: StringBuilder = StringBuilder()
    let first: Bool = true
    let rdns: Array<RDN> = name.getRDNs()
    for (i in 0..rdns.size) {
        if (first) {
            first = false
        }
        else            {
                buf.append(',');
            }
        IETFUtils.appendRDN(buf, rdns[i], defaultSymbols)
    }
    return buf.toString()
    }

}