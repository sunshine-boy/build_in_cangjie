// ASN1Integer.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Integer
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::math

class ASN1Integer {

    static public func getInstance(obj: Any): ASN1Integer {
    if (obj == null || obj instanceof ASN1Integer)        {
            return (ASN1Integer) {
        obj
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1Integer)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1Integer {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1Integer)
    }

    static public func valueOf(value: Int64): ASN1Integer {
    if (value >= 0L && value < SMALL_CONSTANTS.size) {
        return SMALL_CONSTANTS[value]
    }
    return ASN1Integer(value)
    }

    public func getPositiveValue(): BigInt {
    return BigInt(1, bytes)
    }

    public func getValue(): BigInt {
    return BigInt(bytes)
    }

    public func hasValue(x: Int64): Bool {
    return (bytes.size - start) <= 4            && intValue(bytes, start, SIGN_EXT_SIGNED) == x
    }

    public func intPositiveValueExact(): Int64 {
    let count: Int64 = bytes.size - start
    if (count > 4 || (count == 4 && isNegative()))        {
            throw new ArithmeticException("ASN.1 Integer out of positive int range") {
    }
    return intValue(bytes, start, SIGN_EXT_UNSIGNED)
    }

    public func intValueExact(): Int64 {
    let count: Int64 = bytes.size - start
    if (count > 4)        {
            throw new ArithmeticException("ASN.1 Integer out of int range") {
    }
    return intValue(bytes, start, SIGN_EXT_SIGNED)
    }

    public func longValueExact(): Int64 {
    let count: Int64 = bytes.size - start
    if (count > 8)        {
            throw new ArithmeticException("ASN.1 Integer out of long range") {
    }
    return longValue(bytes, start, SIGN_EXT_SIGNED)
    }

    public func isNegative(): Bool {
    return (bytes[start] & 0x80) != 0
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(bytes)
    }

    public func toString(): String {
    return getValue().toString()
    }

    static public func ASN1Integer(): constructor {
    let pos: Int64 = 0, last = bytes.size - 1
    while (pos < last            && bytes[pos] == (bytes[pos + 1] >> 7)) {
        ++pos
    }
    return pos
    }

}