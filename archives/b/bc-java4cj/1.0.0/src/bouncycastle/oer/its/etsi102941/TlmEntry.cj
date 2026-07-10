// TlmEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.TlmEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate

class TlmEntry {

    static public func getInstance(o: Any): TlmEntry {
    if (o instanceof TlmEntry)        {
            return (TlmEntry) {
        o
    }
    if (o != null)        {
            return new TlmEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSelfSignedTLMCertificate(): EtsiTs103097Certificate {
    return selfSignedTLMCertificate
    }

    public func getSuccessorTo(): EtsiTs103097Certificate {
    return successorTo
    }

    public func getAccessPoint(): Url {
    return accessPoint
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{selfSignedTLMCertificate, OEROptional.getInstance(successorTo), accessPoint}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setSelfSignedTLMCertificate(selfSignedTLMCertificate: EtsiTs103097Certificate): Builder {
    this.selfSignedTLMCertificate = selfSignedTLMCertificate
    return this
    }

    public func setSuccessorTo(successorTo: EtsiTs103097Certificate): Builder {
    this.successorTo = successorTo
    return this
    }

    public func setAccessPoint(accessPoint: Url): Builder {
    this.accessPoint = accessPoint
    return this
    }

    public func createTlmEntry(): TlmEntry {
    return TlmEntry(selfSignedTLMCertificate, successorTo, accessPoint)
    }

}