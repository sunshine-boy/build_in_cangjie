// RootCaEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.RootCaEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate

class RootCaEntry {

    static public func getInstance(o: Any): RootCaEntry {
    if (o instanceof RootCaEntry)        {
            return (RootCaEntry) {
        o
    }
    if (o != null)        {
            return new RootCaEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSelfsignedRootCa(): EtsiTs103097Certificate {
    return selfsignedRootCa
    }

    public func getSuccessorTo(): EtsiTs103097Certificate {
    return successorTo
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(selfsignedRootCa, OEROptional.getInstance(successorTo))
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setSelfsignedRootCa(selfsignedRootCa: EtsiTs103097Certificate): Builder {
    this.selfsignedRootCa = selfsignedRootCa
    return this
    }

    public func setSuccessorTo(successorTo: EtsiTs103097Certificate): Builder {
    this.successorTo = successorTo
    return this
    }

    public func createRootCaEntry(): RootCaEntry {
    return RootCaEntry(selfsignedRootCa, successorTo)
    }

}