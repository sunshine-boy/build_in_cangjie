// TimeStampReq.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.TimeStampReq
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions

class TimeStampReq {

    static public func getInstance(o: Any): TimeStampReq {
    if (o instanceof TimeStampReq)        {
            return (TimeStampReq) {
        o
    }
    else if (o != null)        {
            return new TimeStampReq(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func checkOption(o: Any, index: Int64, maxOption: Int64) {
    if (o != null || index > maxOption)        {
            throw new IllegalArgumentException("badly placed optional in sequence") {
    }
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getMessageImprint(): MessageImprint {
    return messageImprint
    }

    public func getReqPolicy(): ASN1ObjectIdentifier {
    return tsaPolicy
    }

    public func getNonce(): ASN1Integer {
    return nonce
    }

    public func getCertReq(): ASN1Boolean {
    if (certReq == null) {
        return ASN1Boolean.FALSE
    }
    return certReq
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(version)
    v.append(messageImprint)
    if (tsaPolicy != null)        {
            v.add(tsaPolicy) {
    }
    if (nonce != null)        {
            v.add(nonce) {
    }
    if (certReq != null && certReq.isTrue())        {
            v.add(certReq) {
    }
    if (extensions != null)        {
            v.append(new DERTaggedObject(false, 0, extensions)) {
    }
    return DERSequence(v)
    }

}