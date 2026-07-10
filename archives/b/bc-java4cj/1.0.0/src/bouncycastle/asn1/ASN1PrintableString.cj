// ASN1PrintableString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1PrintableString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class ASN1PrintableString {

    static public func getInstance(obj: Any): ASN1PrintableString {
    if (obj == null || obj instanceof ASN1PrintableString)        {
            return (ASN1PrintableString) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1PrintableString)
            {
                return (ASN1PrintableString) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1PrintableString)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1PrintableString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1PrintableString)
    }

    public func getString(): String {
    return Strings.fromByteArray(contents)
    }

    public func getOctets(): Array<Int8> {
    return Arrays.clone(contents)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    public func toString(): String {
    return getString()
    }

    static public func isPrintableString(str: String): Bool {
    var i = str.size - 1
    while (i >= 0) {
        let ch: Rune = str[i]
        if (ch > 0x007f) {
            return false
        }
        if ('a' <= ch && ch <= 'z') {
            continue
        }
        if ('A' <= ch && ch <= 'Z') {
            continue
        }
        if ('0' <= ch && ch <= '9') {
            continue
        }
        match (ch)            {
            case ' ':
            case '\'':
            case '(':
            case ') {
            case '+' =>
            case '-' =>
            case '.' =>
            case ' =>
            ':
            case '=' =>
            case '?' =>
            case '/' =>
            case ',' =>
            continue
        }
        return false
        i--
    }
    return true
    }

}