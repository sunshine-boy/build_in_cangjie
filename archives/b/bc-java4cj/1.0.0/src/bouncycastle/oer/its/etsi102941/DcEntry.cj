// DcEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.DcEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfHashedId8

class DcEntry {

    static public func getInstance(o: Any): DcEntry {
    if (o instanceof DcEntry)        {
            return (DcEntry) {
        o
    }
    if (o != null)        {
            return new DcEntry(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getUrl(): Url {
    return url
    }

    public func getCert(): SequenceOfHashedId8 {
    return cert
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(url, cert)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setUrl(url: Url): Builder {
    this.url = url
    return this
    }

    public func setCert(cert: SequenceOfHashedId8): Builder {
    this.cert = cert
    return this
    }

    public func createDcEntry(): DcEntry {
    return DcEntry(url, cert)
    }

}