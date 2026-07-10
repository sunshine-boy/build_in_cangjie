// TSTInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.TSTInfo
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use std::collection

class TSTInfo {

    static public func getInstance(o: Any): TSTInfo {
    if (o instanceof TSTInfo)        {
            return (TSTInfo) {
        o
    }
    else if (o != null)        {
            return new TSTInfo(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getMessageImprint(): MessageImprint {
    return messageImprint
    }

    public func getPolicy(): ASN1ObjectIdentifier {
    return tsaPolicyId
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getAccuracy(): Accuracy {
    return accuracy
    }

    public func getGenTime(): ASN1GeneralizedTime {
    return genTime
    }

    public func getOrdering(): ASN1Boolean {
    return ordering
    }

    public func getNonce(): ASN1Integer {
    return nonce
    }

    public func getTsa(): GeneralName {
    return tsa
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(10)
    seq.append(version)
    seq.append(tsaPolicyId)
    seq.append(messageImprint)
    seq.append(serialNumber)
    seq.append(genTime)
    if (accuracy != null)        {
            seq.add(accuracy) {
    }
    if (ordering != null && ordering.isTrue())        {
            seq.add(ordering) {
    }
    if (nonce != null)        {
            seq.add(nonce) {
    }
    if (tsa != null)        {
            seq.append(new DERTaggedObject(true, 0, tsa)) {
    }
    if (extensions != null)        {
            seq.append(new DERTaggedObject(false, 1, extensions)) {
    }
    return DERSequence(seq)
    }

}