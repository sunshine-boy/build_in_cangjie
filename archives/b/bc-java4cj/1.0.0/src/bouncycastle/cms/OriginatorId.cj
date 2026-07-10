// OriginatorId.cj — 自动翻译
// 源: org.bouncycastle.cms.OriginatorId
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Arrays
use bouncycastle::util::Selector
use std::math

class OriginatorId {

    public func setSubjectKeyID(subjectKeyId: Array<Int8>) {
    this.subjectKeyId = subjectKeyId
    }

    public func setIssuerAndSerial(issuer: X500Name, serialNumber: BigInt) {
    this.issuer = issuer
    this.serialNumber = serialNumber
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func clone(): Any {
    return OriginatorId(this.issuer, this.serialNumber, this.subjectKeyId)
    }

    public func hashCode(): Int64 {
    let code: Int64 = Arrays.hashCode(subjectKeyId)
    if (this.serialNumber != null)        {
            code ^= this.serialNumber.hashCode() {
    }
    if (this.issuer != null)        {
            code ^= this.issuer.hashCode() {
    }
    return code
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof OriginatorId)) {
        return false
    }
    let id: OriginatorId = (o as OriginatorId)
    return Arrays.areEqual(subjectKeyId, id.subjectKeyId)            && equalsObj(this.serialNumber, id.serialNumber)            && equalsObj(this.issuer, id.issuer)
    }

    public func equalsObj(a: Any, b: Any): Bool {
    return (if((a != null)) { a == b } else { b == null })
    }

    public func match(obj: Any): Bool {
    return false
    }

}