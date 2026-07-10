// ASN1BitString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1BitString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Integers
use std::io

class for {

    static public func getInstance(obj: Any): ASN1BitString {
    if (obj == null || obj instanceof ASN1BitString)        {
            return (ASN1BitString) {
        obj
    }
    //      else if (obj instanceof ASN1BitStringParser)
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1BitString)
            {
                return (ASN1BitString)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1BitString)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct BIT STRING from byte[]", e);
            }
        }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1BitString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1BitString)
    }

    public func getPadBits(bitString: Int64): Int64 {
    let val: Int64 = 0
    var i = 3
    while (i >= 0) {
        //
        // this may look a little odd, but if it isn't done like this pre jdk1.2
        // JVM's break!
        s pre jdk1.2JVM's break!
            //
            if (i != 0)
            {
                if ((bitString >> (i * 8)) != 0)
                {
                    val = (bitString >> (i * 8)) & 0xFF;
                    break;
                }
            }
            else
            {
                if (bitString != 0)
                {
                    val = bitString & 0xFF;
                    break;
                }
            }
        i--
    }
    if (val == 0) {
        return 0
    }
    let bits: Int64 = 1
    while (((val <<= 1) & 0xFF) != 0) {
        bits++
    }
    return 8 - bits
    }

    public func getBytes(bitString: Int64): Array<Int8> {
    if (bitString == 0) {
        return Array<Int8>(0)
    }
    let bytes: Int64 = 4
    var i = 3
    while (i >= 1) {
        if ((bitString & (0xFF << (i * 8))) != 0) {
            break
        }
        bytes--
        i--
    }
    let result: Array<Int8> = Array<Int8>(bytes)
    for (i in 0..bytes) {
        result[i] = (byte) ((bitString >> (i * 8)) & 0xFF)
    }
    return result
    }

    public func write(b: Int64) {
    buf[pos++] = (byte)b
    }

    public func getBitStream(): InputStream {
    return ByteArrayInputStream(contents, 1, contents.size - 1)
    }

    public func getOctetStream(): InputStream {
    let padBits: Int64 = contents[0] & 0xFF
    if (0 != padBits)        {
            throw new IOException("expected octet-aligned bitstring, but found padBits: " + padBits) {
    }
    return getBitStream()
    }

    public func parser(): ASN1BitStringParser {
    return this
    }

    public func getString(): String {
    var string: Array<Int8>
    try        {
            string = getEncoded();
        }
    catch (IOException e)        {
            throw new ASN1ParsingException("Internal error encoding BitString", e);
        }
    let buf: StringBuilder = StringBuilder(1 + string.size * 2)
    buf.append('#')
    var i = 0
    while (i != string.size) {
        let b: Int8 = string[i]
        buf.append(table[(b >>> 4) & 0xf])
        buf.append(table[b & 0xf])
        i++
    }
    return buf.toString()
    }

    public func intValue(): Int64 {
    let value: Int64 = 0
    let end: Int64 = min(5, contents.size - 1)
    for (i in 0..end) {
        value |= (contents[i] & 0xFF) << (8 * (i - 1))
    }
    if (1 <= end && end < 5)        {
            int padBits = contents[0] & 0xFF;
            byte der = (byte)(contents[end] & (0xFF << padBits));
            value |= (der & 0xFF) << (8 * (end - 1)) {
    }
    return value
    }

    public func getOctets(): Array<Int8> {
    if (contents[0] != 0)        {
            throw new IllegalStateException("attempt to get non-octet aligned data from BIT STRING") {
    }
    if (contents.size == 1) {
        return ASN1OctetString.EMPTY_OCTETS
    }
    return Arrays.copyOfRange(contents, 1, contents.size)
    }

    public func getBytesLength(): Int64 {
    return contents.size - 1
    }

    public func isOctetAligned(): Bool {
    return getPadBits() == 0
    }

    public func toString(): String {
    return getString()
    }

    public func hashCode(): Int64 {
    if (contents.size < 2) {
        return 1
    }
    let padBits: Int64 = contents[0] & 0xFF
    let last: Int64 = contents.size - 1
    let lastOctetDER: Int8 = (contents[last] & (0xFF << padBits)).toInt8()
    let hc: Int64 = Arrays.hashCode(contents, 0, last)
    hc *= 257
    hc ^= lastOctetDER
    return hc
    }

    public func getLoadedObject(): ASN1Primitive {
    return this.toASN1Primitive()
    }

}