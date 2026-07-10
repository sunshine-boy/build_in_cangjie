// ASN1Enumerated.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Enumerated
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use std::io
use std::math

class ASN1Enumerated {

    static public func getInstance(obj: Any): ASN1Enumerated {
    if (obj == null || obj instanceof ASN1Enumerated)        {
            return (ASN1Enumerated) {
        obj
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1Enumerated)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1Enumerated {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1Enumerated)
    }

    public func getValue(): BigInt {
    return BigInt(contents)
    }

    public func hasValue(x: Int64): Bool {
    return (contents.size - start) <= 4            && ASN1Integer.intValue(contents, start, ASN1Integer.SIGN_EXT_SIGNED) == x
    }

    public func intValueExact(): Int64 {
    let count: Int64 = contents.size - start
    if (count > 4)        {
            throw new ArithmeticException("ASN.1 Enumerated out of int range") {
    }
    return ASN1Integer.intValue(contents, start, ASN1Integer.SIGN_EXT_SIGNED)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    static public func createPrimitive(contents: Array<Int8>, clone: Bool): ASN1Enumerated {
    let length: Int64 = contents.size
    if (length > 1)        {
            return new ASN1Enumerated(contents, clone) {
    }
    if (length == 0)        {
            throw new IllegalArgumentException("ENUMERATED has zero length") {
    }
    let value: Int64 = contents[0] & 0xFF
    if (value >= CACHE.size)        {
            return new ASN1Enumerated(contents, clone) {
    }
    let possibleMatch: ASN1Enumerated = CACHE[value]
    if (possibleMatch == null)        {
            CACHE[value] = possibleMatch = new ASN1Enumerated(contents, clone) {
    }
    return possibleMatch
    }

}