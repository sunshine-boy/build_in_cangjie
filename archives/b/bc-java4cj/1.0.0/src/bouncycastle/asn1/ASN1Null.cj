// ASN1Null.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Null
// 模块: bouncycastle::asn1

use bouncycastle::util::Exceptions
use std::io

class ASN1Null {

    static public func getInstance(o: Any): ASN1Null {
    if (o instanceof ASN1Null)        {
            return (ASN1Null) {
        o
    }
    if (o != null)        {
            try
            {
                return (ASN1Null)TYPE.fromByteArray((byte[])o);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct NULL from byte[]", e) {
        ;
            }
    }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1Null {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1Null)
    }

    public func hashCode(): Int64 {
    return -1
    }

    public func toString(): String {
    return "NULL"
    }

    static public func checkContentsLength(contentsLength: Int64) {
    if (0 != contentsLength)        {
            throw new IllegalStateException("malformed NULL encoding encountered") {
    }
    }

    static public func createPrimitive(contentsLength: Int64): ASN1Null {
    checkContentsLength(contentsLength)
    return DERNull.INSTANCE
    }

}