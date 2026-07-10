// IssuingDistributionPoint.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.IssuingDistributionPoint
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Strings

class IssuingDistributionPoint {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): IssuingDistributionPoint {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func onlyContainsUserCerts(): Bool {
    return onlyContainsUserCerts
    }

    public func onlyContainsCACerts(): Bool {
    return onlyContainsCACerts
    }

    public func isIndirectCRL(): Bool {
    return indirectCRL
    }

    public func onlyContainsAttributeCerts(): Bool {
    return onlyContainsAttributeCerts
    }

    public func getDistributionPoint(): DistributionPointName {
    return distributionPoint
    }

    public func getOnlySomeReasons(): ReasonFlags {
    return onlySomeReasons
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

    public func toString(): String {
    let sep: String = Strings.lineSeparator()
    let buf: StringBuilder = StringBuilder()
    buf.append("IssuingDistributionPoint: [")
    buf.append(sep)
    if (distributionPoint != null)        {
            appendObject(buf, sep, "distributionPoint", distributionPoint.toString()) {
    }
    if (onlyContainsUserCerts)        {
            appendObject(buf, sep, "onlyContainsUserCerts", booleanToString(onlyContainsUserCerts)) {
    }
    if (onlyContainsCACerts)        {
            appendObject(buf, sep, "onlyContainsCACerts", booleanToString(onlyContainsCACerts)) {
    }
    if (onlySomeReasons != null)        {
            appendObject(buf, sep, "onlySomeReasons", onlySomeReasons.toString()) {
    }
    if (onlyContainsAttributeCerts)        {
            appendObject(buf, sep, "onlyContainsAttributeCerts", booleanToString(onlyContainsAttributeCerts)) {
    }
    if (indirectCRL)        {
            appendObject(buf, sep, "indirectCRL", booleanToString(indirectCRL)) {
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

    public func booleanToString(value: Bool): String {
    return (if(value) { "true" } else { "false" })
    }

}