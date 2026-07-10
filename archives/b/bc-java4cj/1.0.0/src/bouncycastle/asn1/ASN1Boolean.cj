// ASN1Boolean.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Boolean
// 模块: bouncycastle::asn1

use bouncycastle::util::Exceptions
use std::io

class ASN1Boolean {

    static public func fromContents(contents: Int8): ASN1Boolean {
    return createPrimitive(contents)
    }

    static public func getInstance(obj: Any): ASN1Boolean {
    if (obj == null || obj instanceof ASN1Boolean)        {
            return (ASN1Boolean) {
        obj
    }
    if (obj instanceof byte[])        {
            byte[] enc = (byte[])obj;
            try
            {
                return (ASN1Boolean)TYPE.fromByteArray(enc);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct boolean from byte[]", e) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1Boolean {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1Boolean)
    }

    public func isFalse(): Bool {
    return contents == FALSE_VALUE
    }

    public func isTrue(): Bool {
    return contents != FALSE_VALUE
    }

    public func hashCode(): Int64 {
    return (if(isTrue()) { 1 } else { 0 })
    }

    public func toString(): String {
    return (if(isTrue()) { "TRUE" } else { "FALSE" })
    }

    static public func checkContentsLength(contentsLength: Int64) {
    if (contentsLength != 1)        {
            throw new IllegalArgumentException("BOOLEAN value should have 1 byte in it") {
    }
    }

    static public func createPrimitive(contents: Array<Int8>): ASN1Boolean {
    checkContentsLength(contents.size)
    return createPrimitive(contents[0])
    }

}