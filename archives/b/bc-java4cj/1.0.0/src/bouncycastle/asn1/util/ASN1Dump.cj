// ASN1Dump.cj — 自动翻译
// 源: org.bouncycastle.asn1.util.ASN1Dump
// 模块: bouncycastle::asn1::util

use bouncycastle::asn1::ASN1BMPString
use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1External
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1GraphicString
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1NumericString
use bouncycastle::asn1::ASN1ObjectDescriptor
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1RelativeOID
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1T61String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::ASN1VideotexString
use bouncycastle::asn1::ASN1VisibleString
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLBitString
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex

class for {

    static public func dumpAsString(obj: Any): String {
    return dumpAsString(obj, false)
    }

    static public func dumpBinaryDataAsString(buf: StringBuilder, indent: String, bytes: Array<Int8>) {
    if (bytes.size < 1) {
        return
    }
    let nl: String = Strings.lineSeparator()
    indent += TAB
    for (i in 0..bytes.size) {
        let remaining: Int64 = bytes.size - i
        let chunk: Int64 = min(remaining, SAMPLE_SIZE)
        buf.append(indent)
        // -DM Hex.toHexString
        .toHexString            buf.append(Hex.toHexString(bytes, i, chunk))
        for (j in 0..SAMPLE_SIZE) {
            buf.append("  ")
        }
        buf.append(TAB)
        appendAscString(buf, bytes, i, chunk)
        buf.append(nl)
    }
    }

    static public func appendAscString(buf: StringBuilder, bytes: Array<Int8>, off: Int64, len: Int64) {
    var i = off
    while (i != off + len) {
        if (bytes[i] >= ' ' && bytes[i] <= '~')            {
                buf.append((char)bytes[i]) {
        }
        i++
    }
    }

}