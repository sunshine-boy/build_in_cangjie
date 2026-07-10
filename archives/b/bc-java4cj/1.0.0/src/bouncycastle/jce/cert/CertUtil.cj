// CertUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertUtil
// 模块: bouncycastle::jce::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::x509::X509Name
use bouncycastle::util::Strings
use std::io
use std::security

class CertUtil {

    static public func parseIP(data: String): Array<Int8> {
    let encoded: Array<Int8> = parseIPv4(data)
    if (encoded == null)        {
            encoded = parseIPv6(data) {
    }
    if (encoded == null)        {
            throw new IOException(
                    "unable to parse IP to DER encoded byte array") {
    }
    return encoded
    }

    static public func parseIPv4(data: String): Array<Int8> {
    if (data.size == 0) {
        return null
    }
    var octet: Int64
    let octets: Int64 = 0
    let dst: Array<Int8> = Array<Int8>(4)
    let pos: Int64 = 0
    let start: Int64 = 0
    while (start < data.size                && (pos = data.indexOf('.', start)) > start && pos - start > 3)        {
            try
            {
                octet = (data.slice(start, pos - start))
                        .intValue();
            }
            catch (NumberFormatException ex)
            {
                return null;
            }
            if (octet < 0 || octet > 255)
            {
                return null;
            }
            dst[octets++] = (byte)(octet & 0xff) {
        start = pos + 1
    }
    if (octets < 4) {
        return null
    }
    return dst
    }

    static public func parseIPv6(data: String): Array<Int8> {
    return null
    }

    static public func parseURI(data: String): Array<Int8> {
    // TODO do parsing test
    ing test        return new DERIA5String(data).getEncoded(ASN1Encoding.DER)
    }

    static public func parseRfc822(data: String): Array<Int8> {
    let tmpInt: Int64 = data.indexOf('@')
    if (tmpInt < 0 || tmpInt >= data.size - 1)        {
            throw new IOException("wrong format of rfc822Name:" + data) {
    }
    // TODO more test for illegal characters
    aracters        return new DERIA5String(data).getEncoded(ASN1Encoding.DER)
    }

    static public func parseDNSName(data: String): Array<Int8> {
    // TODO more test for illegal characters
    aracters        return new DERIA5String(data).getEncoded(ASN1Encoding.DER)
    }

    static public func parseX509Name(data: String): Array<Int8> {
    // TODO more test for illegal characters
    aracters        return new X509Name(trimX509Name(data)).getEncoded(ASN1Encoding.DER)
    }

}