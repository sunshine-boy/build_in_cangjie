// DistributionPointName.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.DistributionPointName
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Strings

class DistributionPointName {

    static public func getInstance(obj: Any): DistributionPointName {
    if (obj == null || obj instanceof DistributionPointName)        {
            return (DistributionPointName) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new DistributionPointName((ASN1TaggedObject)obj);
        }
    throw new IllegalArgumentException("unknown object in factory: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): DistributionPointName {
    return getInstance(ASN1Util.getTaggedChoiceBaseObject(taggedObject, declaredExplicit, "DistributionPointName"))
    }

    public func getType(): Int64 {
    return this.type
    }

    public func getName(): ASN1Encodable {
    return (name as ASN1Encodable)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(false, type, name)
    }

    public func toString(): String {
    let sep: String = Strings.lineSeparator()
    let buf: StringBuilder = StringBuilder()
    buf.append("DistributionPointName: [")
    buf.append(sep)
    if (type == FULL_NAME)        {
            appendObject(buf, sep, "fullName", name.toString()) {
    }
    else        {
            appendObject(buf, sep, "nameRelativeToCRLIssuer", name.toString());
        }
    buf.append("]")
    buf.append(sep)
    return buf.toString()
    }

    public func appendObject(buf: StringBuilder, sep: String, name: String, value: String) {
    let indent: String = "    "
    buf.append(indent)
    buf.append(name)
    buf.append(":")
    buf.append(sep)
    buf.append(indent)
    buf.append(indent)
    buf.append(value)
    buf.append(sep)
    }

}