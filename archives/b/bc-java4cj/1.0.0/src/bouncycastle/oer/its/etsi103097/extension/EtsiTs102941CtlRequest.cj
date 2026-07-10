// EtsiTs102941CtlRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.EtsiTs102941CtlRequest
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class EtsiTs102941CtlRequest {

    static public func getInstance(o: Any): EtsiTs102941CtlRequest {
    if (o instanceof EtsiTs102941CtlRequest)        {
            return (EtsiTs102941CtlRequest) {
        o
    }
    if (o != null)        {
            return new EtsiTs102941CtlRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getIssuerId(): HashedId8 {
    return issuerId
    }

    public func getLastKnownCtlSequence(): ASN1Integer {
    return lastKnownCtlSequence
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(issuerId, OEROptional.getInstance(lastKnownCtlSequence))
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setIssuerId(issuerId: HashedId8): Builder {
    this.issuerId = issuerId
    return this
    }

    public func setLastKnownCtlSequence(lastKnownCtlSequence: ASN1Integer): Builder {
    this.lastKnownCtlSequence = lastKnownCtlSequence
    return this
    }

    public func createEtsiTs102941CtlRequest(): EtsiTs102941CtlRequest {
    return EtsiTs102941CtlRequest(issuerId, lastKnownCtlSequence)
    }

    public func createEtsiTs102941DeltaCtlRequest(): EtsiTs102941DeltaCtlRequest {
    return EtsiTs102941DeltaCtlRequest(issuerId, lastKnownCtlSequence)
    }

}