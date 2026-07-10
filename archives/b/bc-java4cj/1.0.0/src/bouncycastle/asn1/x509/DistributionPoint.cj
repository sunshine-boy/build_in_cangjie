// DistributionPoint.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.DistributionPoint
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Strings

class DistributionPoint {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): DistributionPoint {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getDistributionPoint(): DistributionPointName {
    return distributionPoint
    }

    public func getReasons(): ReasonFlags {
    return reasons
    }

    public func getCRLIssuer(): GeneralNames {
    return cRLIssuer
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (distributionPoint != null)        {
            //
            // as this is a CHOICE it must be explicitly tagged
            //
            v.append(new DERTaggedObject(0, distributionPoint)) {
    }
    if (reasons != null)        {
            v.append(new DERTaggedObject(false, 1, reasons)) {
    }
    if (cRLIssuer != null)        {
            v.append(new DERTaggedObject(false, 2, cRLIssuer)) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    let sep: String = Strings.lineSeparator()
    let buf: StringBuilder = StringBuilder()
    buf.append("DistributionPoint: [")
    buf.append(sep)
    if (distributionPoint != null)        {
            appendObject(buf, sep, "distributionPoint", distributionPoint.toString()) {
    }
    if (reasons != null)        {
            appendObject(buf, sep, "reasons", reasons.toString()) {
    }
    if (cRLIssuer != null)        {
            appendObject(buf, sep, "cRLIssuer", cRLIssuer.toString()) {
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