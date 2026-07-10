// EtsiTs102941CrlRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.EtsiTs102941CrlRequest
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32

class EtsiTs102941CrlRequest {

    static public func getInstance(o: Any): EtsiTs102941CrlRequest {
    if (o instanceof EtsiTs102941CrlRequest)        {
            return (EtsiTs102941CrlRequest) {
        o
    }
    if (o != null)        {
            return new EtsiTs102941CrlRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getIssuerId(): HashedId8 {
    return issuerId
    }

    public func getLastKnownUpdate(): Time32 {
    return lastKnownUpdate
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(issuerId, OEROptional.getInstance(lastKnownUpdate))
    }

    public func setIssuerId(issuerId: HashedId8): Builder {
    this.issuerId = issuerId
    return this
    }

    public func setLastKnownUpdate(lastKnownUpdate: Time32): Builder {
    this.lastKnownUpdate = lastKnownUpdate
    return this
    }

    public func createEtsiTs102941CrlRequest(): EtsiTs102941CrlRequest {
    return EtsiTs102941CrlRequest(issuerId, lastKnownUpdate)
    }

}