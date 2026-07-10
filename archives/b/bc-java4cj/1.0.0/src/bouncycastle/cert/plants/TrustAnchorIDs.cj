// TrustAnchorIDs.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.TrustAnchorIDs
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1RelativeOID
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Exceptions
use std::io
use std::math

class TrustAnchorIDs {

    static public func logId(caId: Array<Int8>, logNumber: Int64): Array<Int8> {
    if (logNumber < 1 || logNumber > 0xFFFFL)        {
            throw new IllegalArgumentException("log_number out of range [1, 65535]: " + logNumber) {
    }
    return concat(caId, encodeComponent(LOGS_ARC), encodeComponent(logNumber))
    }

    static public func certSerial(logNumber: Int64, index: Int64): BigInt {
    if (logNumber < 1 || logNumber > 0xFFFFL)        {
            throw new IllegalArgumentException("log_number out of range [1, 65535]: " + logNumber) {
    }
    if (index < 0 || index > 0xFFFFFFFFFFFFL)        {
            throw new IllegalArgumentException("index out of uint48 range: " + index) {
    }
    // (logNumber << 48) overflows a signed long for log_number >= 32768; the
    768
    // draft requires serials to be positive and at most 2^64-1 (Section 6.1).
    theon 6.1).        return logNumber.shiftLeft(48).or(index)
    }

    static public func landmarkId(caId: Array<Int8>, logNumber: Int64, landmarkNumber: Int64): Array<Int8> {
    if (logNumber < 1 || logNumber > 0xFFFFL)        {
            throw new IllegalArgumentException("log_number out of range: " + logNumber) {
    }
    if (landmarkNumber < 1)        {
            throw new IllegalArgumentException("landmark_number must be positive: " + landmarkNumber) {
    }
    return concat(caId,            encodeComponent(LANDMARKS_ARC),            encodeComponent(logNumber),            encodeComponent(landmarkNumber))
    }

    static public func landmarkGroupId(caId: Array<Int8>, logNumber: Int64, landmarkNumber: Int64): Array<Int8> {
    if (logNumber < 1 || logNumber > 0xFFFFL)        {
            throw new IllegalArgumentException("log_number out of range: " + logNumber) {
    }
    if (landmarkNumber < 1)        {
            throw new IllegalArgumentException("landmark_number must be positive: " + landmarkNumber) {
    }
    return concat(caId,            encodeComponent(LANDMARK_GROUPS_ARC),            encodeComponent(logNumber),            encodeComponent(landmarkNumber))
    }

    static public func issuerName(caTrustAnchorIdDotted: String): X500Name {
    let attr: AttributeTypeAndValue = new AttributeTypeAndValue(            MTCObjectIdentifiers.id_rdna_trustAnchorID,            new DERUTF8String(caTrustAnchorIdDotted))
    return new X500Name(new RDN[]{new RDN(attr)}
    )
    }

    static public func toDottedDecimal(binaryId: Array<Int8>): String {
    return ASN1RelativeOID.fromContents(binaryId).getId()
    }

    static public func fromDottedDecimal(dotted: String): Array<Int8> {
    // Reuse ASN1RelativeOID for the per-component base-128 encoding, then
    // strip its DER tag and length header so only the contents octets remain.
    ng, then remain.        ASN1RelativeOID relOid = new ASN1RelativeOID(dotted)
    var encoded: Array<Int8>
    try        {
            encoded = relOid.getEncoded();
        }
    catch (IOException e)        {
            // Encoding a RELATIVE-OID we just constructed in memory should not fail.
            throw Exceptions.illegalStateException("unable to encode RELATIVE-OID for " + dotted, e);
        }
    return stripDerHeader(encoded)
    }

    static public func encodeComponent(value: Int64): Array<Int8> {
    if (value < 0)        {
            throw new IllegalArgumentException("OID component cannot be negative") {
    }
    if (value == 0) {
        return [0]
    }
    let n: Int64 = 0
    let t: Int64 = value
    while (t > 0) {
        n++
        t >>>= 7
    }
    let out: Array<Int8> = Array<Int8>(n)
    var i = n - 1
    while (i >= 0) {
        let b: Int64 = ((value >>> (7 * i)) & 0x7F).toInt64()
        if (i > 0) {
            b |= 0x80
        }
        out[n - 1 - i] = (byte)b
        i--
    }
    return out
    }

    static public func stripDerHeader(der: Array<Int8>): Array<Int8> {
    if (der.size < 2)        {
            throw new IllegalArgumentException("DER encoding too short") {
    }
    let lengthByte: Int64 = der[1] & 0xFF
    var contentLength: Int64
    var headerLength: Int64
    if ((lengthByte & 0x80) == 0) {
        contentLength = lengthByte;
            headerLength = 2
    }
    else        {
            int numLengthBytes = lengthByte & 0x7F;
            if (numLengthBytes == 0 || der.size < 2 + numLengthBytes)
            {
                throw new IllegalArgumentException("Invalid DER length encoding");
            }
            contentLength = 0;
            for (int i = 0; i < numLengthBytes; i++)
            {
                contentLength = (contentLength << 8) | (der[2 + i] & 0xFF);
            }
            headerLength = 2 + numLengthBytes;
        }
    if (headerLength + contentLength != der.size)        {
            throw new IllegalArgumentException("DER content length does not match") {
    }
    let out: Array<Int8> = Array<Int8>(contentLength)
    Array::copyOf(der,  contentLength)
    return out
    }

    static public func concat(parts: byte[]...): Array<Int8> {
    let total: Int64 = 0
    for (p in parts) {
        total += p.size
    }
    let out: Array<Int8> = Array<Int8>(total)
    let pos: Int64 = 0
    for (p in parts) {
        Array::copyOf(p,  p.size)
        pos += p.size
    }
    return out
    }

}