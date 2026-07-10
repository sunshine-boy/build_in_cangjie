// ASN1VisibleString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1VisibleString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class ASN1VisibleString {

    static public func getInstance(obj: Any): ASN1VisibleString {
    if (obj == null || obj instanceof ASN1VisibleString)        {
            return (ASN1VisibleString) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1VisibleString)
            {
                return (ASN1VisibleString) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1VisibleString)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1VisibleString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1VisibleString)
    }

    public func getString(): String {
    return Strings.fromByteArray(contents)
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

}