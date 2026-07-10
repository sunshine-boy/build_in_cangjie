// EaEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.EaEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate

class EaEntry {

    static public func getInstance(o: Any): EaEntry {
    if (o instanceof EaEntry)        {
            return (EaEntry) {
        o
    }
    if (o != null)        {
            return new EaEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getEaCertificate(): EtsiTs103097Certificate {
    return eaCertificate
    }

    public func getAaAccessPoint(): Url {
    return aaAccessPoint
    }

    public func getItsAccessPoint(): Url {
    return itsAccessPoint
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            eaCertificate, aaAccessPoint, OEROptional.getInstance(itsAccessPoint)
        }
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setEaCertificate(eaCertificate: EtsiTs103097Certificate): Builder {
    this.eaCertificate = eaCertificate
    return this
    }

    public func setAaAccessPoint(aaAccessPoint: Url): Builder {
    this.aaAccessPoint = aaAccessPoint
    return this
    }

    public func setItsAccessPoint(itsAccessPoint: Url): Builder {
    this.itsAccessPoint = itsAccessPoint
    return this
    }

    public func createEaEntry(): EaEntry {
    return EaEntry(eaCertificate, aaAccessPoint, itsAccessPoint)
    }

}