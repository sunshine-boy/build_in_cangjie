// RevokeRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.RevokeRequest
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::util::Arrays
use std::math

class RevokeRequest {

    static public func getInstance(o: Any): RevokeRequest {
    if (o instanceof RevokeRequest)        {
            return (RevokeRequest) {
        o
    }
    if (o != null)        {
            return new RevokeRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getName(): X500Name {
    return name
    }

    public func getSerialNumber(): BigInt {
    return serialNumber.getValue()
    }

    public func getReason(): CRLReason {
    return reason
    }

    public func getInvalidityDate(): ASN1GeneralizedTime {
    return invalidityDate
    }

    public func setInvalidityDate(invalidityDate: ASN1GeneralizedTime) {
    this.invalidityDate = invalidityDate
    }

    public func getPassphrase(): ASN1OctetString {
    return passphrase
    }

    public func setPassphrase(passphrase: ASN1OctetString) {
    this.passphrase = passphrase
    }

    public func getComment(): DERUTF8String {
    return (if((null == comment || comment is DERUTF8String)) { (comment as DERUTF8String) } else { new DERUTF8String(comment.getString()) })
    }

    public func getCommentUTF8(): ASN1UTF8String {
    return comment
    }

    public func setComment(comment: ASN1UTF8String) {
    this.comment = comment
    }

    public func getPassPhrase(): Array<Int8> {
    if (passphrase != null)        {
            return Arrays.clone(passphrase.getOctets()) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(name)
    v.append(serialNumber)
    v.append(reason)
    if (invalidityDate != null)        {
            v.add(invalidityDate) {
    }
    if (passphrase != null)        {
            v.add(passphrase) {
    }
    if (comment != null)        {
            v.add(comment) {
    }
    return DERSequence(v)
    }

}