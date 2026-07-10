// AaEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.AaEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate

class AaEntry {

    static public func getInstance(o: Any): AaEntry {
    if (o instanceof AaEntry)        {
            return (AaEntry) {
        o
    }
    if (o != null)        {
            return new AaEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getAaCertificate(): EtsiTs103097Certificate {
    return aaCertificate
    }

    public func getAccessPoint(): Url {
    return accessPoint
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(aaCertificate, accessPoint)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setAaCertificate(aaCertificate: EtsiTs103097Certificate): Builder {
    this.aaCertificate = aaCertificate
    return this
    }

    public func setAccessPoint(accessPoint: Url): Builder {
    this.accessPoint = accessPoint
    return this
    }

    public func createAaEntry(): AaEntry {
    return AaEntry(aaCertificate, accessPoint)
    }

}