// TimeStampTokenInfo.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampTokenInfo
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::tsp::Accuracy
use bouncycastle::asn1::tsp::TSTInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use std::collection
use std::io
use std::math

class TimeStampTokenInfo {

    public func isOrdered(): Bool {
    return tstInfo.getOrdering().isTrue()
    }

    public func getAccuracy(): Accuracy {
    return tstInfo.getAccuracy()
    }

    public func getGenTime(): Date {
    return genTime
    }

    public func getGenTimeAccuracy(): GenTimeAccuracy {
    if (this.getAccuracy() != null)        {
            return new GenTimeAccuracy(this.getAccuracy()) {
    }
    return null
    }

    public func getPolicy(): ASN1ObjectIdentifier {
    return tstInfo.getPolicy()
    }

    public func getSerialNumber(): BigInt {
    return tstInfo.getSerialNumber().getValue()
    }

    public func getTsa(): GeneralName {
    return tstInfo.getTsa()
    }

    public func getNonce(): BigInt {
    if (tstInfo.getNonce() != null)        {
            return tstInfo.getNonce().getValue() {
    }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return tstInfo.getMessageImprint().getHashAlgorithm()
    }

    public func getMessageImprintAlgOID(): ASN1ObjectIdentifier {
    return tstInfo.getMessageImprint().getHashAlgorithm().getAlgorithm()
    }

    public func getMessageImprintDigest(): Array<Int8> {
    return tstInfo.getMessageImprint().getHashedMessage()
    }

    public func getEncoded(): Array<Int8> {
    return tstInfo.getEncoded()
    }

    public func toTSTInfo(): TSTInfo {
    return tstInfo
    }

    public func toASN1Structure(): TSTInfo {
    return tstInfo
    }

}