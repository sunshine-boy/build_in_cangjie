// ASN1BMPString.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1BMPString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class ASN1BMPString {

    static public func getInstance(obj: Any): ASN1BMPString {
    if (obj == null || obj instanceof ASN1BMPString)        {
            return (ASN1BMPString) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1BMPString)
            {
                return (ASN1BMPString) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1BMPString)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1BMPString {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1BMPString)
    }

    public func getString(): String {
    return String(string)
    }

    public func toString(): String {
    return getString()
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(string)
    }

    static public func createPrimitive(contents: Array<Int8>): ASN1BMPString {
    return DERBMPString(contents)
    }

}