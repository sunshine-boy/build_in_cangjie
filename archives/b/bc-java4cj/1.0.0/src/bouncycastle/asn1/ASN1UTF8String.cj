// ASN1UTF8String.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1UTF8String
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class ASN1UTF8String {

    static public func getInstance(obj: Any): ASN1UTF8String {
    if (obj == null || obj instanceof ASN1UTF8String)        {
            return (ASN1UTF8String) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1UTF8String)
            {
                return (ASN1UTF8String) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1UTF8String)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1UTF8String {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1UTF8String)
    }

    public func getString(): String {
    return Strings.fromUTF8ByteArray(contents)
    }

    public func toString(): String {
    return getString()
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

}