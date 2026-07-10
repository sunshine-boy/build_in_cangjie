// ASN1UniversalString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1UniversalString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use std::io

class ASN1UniversalString {

    static public func getInstance(obj: Any): ASN1UniversalString {
    if (obj == null || obj instanceof ASN1UniversalString)        {
            return (ASN1UniversalString) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1UniversalString)
            {
                return (ASN1UniversalString) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1UniversalString)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1UniversalString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1UniversalString)
    }

    public func getString(): String {
    let dl: Int64 = contents.size
    let buf: StringBuilder = new StringBuilder(3 + 2 * (ASN1OutputStream.getLengthOfDL(dl) + dl))
    buf.append("#1C")
    encodeHexDL(buf, dl)
    for (i in 0..dl) {
        encodeHexByte(buf, contents[i])
    }
    return buf.toString()
    }

    public func toString(): String {
    return getString()
    }

    public func getOctets(): Array<Int8> {
    return Arrays.clone(contents)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    static public func encodeHexByte(buf: StringBuilder, i: Int64) {
    buf.append(table[(i >>> 4) & 0xF])
    buf.append(table[i & 0xF])
    }

    static public func encodeHexDL(buf: StringBuilder, dl: Int64) {
    if (dl < 128)        {
            encodeHexByte(buf, dl) {
        ;
            return
    }
    let stack: Array<Int8> = Array<Int8>(5)
    let pos: Int64 = 5
    while (true) {
        stack[--pos] = (byte)dl
        dl >>>= 8
        if (!(dl != 0)) {
            break
        }
    }
    let count: Int64 = stack.size - pos
    stack[--pos] = (byte)(0x80 | count)
    while (true) {
        encodeHexByte(buf, stack[pos++])
        if (!(pos < stack.size)) {
            break
        }
    }
    }

}