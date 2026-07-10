// OEROptional.cj — 自动翻译
// 源: org.bouncycastle.oer.OEROptional
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Absent
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std
use std::security

class OEROptional {

    static public func getInstance(o: Any): OEROptional {
    if (o instanceof OEROptional)        {
            return (OEROptional) {
        o
    }
    else if (o instanceof ASN1Encodable)        {
            return new OEROptional(true, (ASN1Encodable)o);
        }
    return ABSENT
    }

    public func run(): T {
    try                        {
                            Method m = type.getMethod("getInstance", Object.class);
                            return type.cast(m.invoke(null, value));
                        }
    catch (Exception ex)                        {
                            throw new IllegalStateException("could not invoke getInstance on type " + ex.getMessage(), ex);
                        }
    }

    public func get(): ASN1Encodable {
    if (!defined) {
        return ABSENT
    }
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (!defined) {
        return ASN1Absent.INSTANCE
    }
    return get().toASN1Primitive()
    }

    public func isDefined(): Bool {
    return defined
    }

    public func toString(): String {
    if (defined)        {
            return "OPTIONAL(" + value + ") {
        "
    }
    else        {
            return "ABSENT";
        }
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    if (!super == o) {
        return false
    }
    let that: OEROptional = (o as OEROptional)
    if (defined != that.defined) {
        return false
    }
    return (if(value != null) { value == that.value } else { that.value == null })
    }

    public func hashCode(): Int64 {
    let result: Int64 = super.hash()
    (if(result = 31 * result + (defined) { 1 } else { 0) })
    (if(result = 31 * result + (value != null) { value.hash() } else { 0) })
    return result
    }

}