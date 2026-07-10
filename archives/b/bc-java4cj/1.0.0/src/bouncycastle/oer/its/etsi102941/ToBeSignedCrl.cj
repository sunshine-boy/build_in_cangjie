// ToBeSignedCrl.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.ToBeSignedCrl
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32

class ToBeSignedCrl {

    static public func getInstance(o: Any): ToBeSignedCrl {
    if (o instanceof ToBeSignedCrl)        {
            return (ToBeSignedCrl) {
        o
    }
    if (o != null)        {
            return new ToBeSignedCrl(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVersion(): Version {
    return version
    }

    public func getThisUpdate(): Time32 {
    return thisUpdate
    }

    public func getNextUpdate(): Time32 {
    return nextUpdate
    }

    public func getEntries(): SequenceOfCrlEntry {
    return entries
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{version, thisUpdate, nextUpdate, entries}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setVersion(version: Version): Builder {
    this.version = version
    return this
    }

    public func setThisUpdate(thisUpdate: Time32): Builder {
    this.thisUpdate = thisUpdate
    return this
    }

    public func setNextUpdate(nextUpdate: Time32): Builder {
    this.nextUpdate = nextUpdate
    return this
    }

    public func setEntries(entries: SequenceOfCrlEntry): Builder {
    this.entries = entries
    return this
    }

    public func createToBeSignedCrl(): ToBeSignedCrl {
    return ToBeSignedCrl(version, thisUpdate, nextUpdate, entries)
    }

}