// Evidence.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.Evidence
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::tsp::EvidenceRecord

class Evidence {

    static public func getInstance(obj: Any): Evidence {
    if (obj == null || obj instanceof Evidence)        {
            return (Evidence) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new Evidence(ASN1TaggedObject.getContextInstance(obj));
        }
    throw Error("unknown object in getInstance")
    }

    public func getTstEvidence(): TimeStampTokenEvidence {
    return tstEvidence
    }

    public func getErsEvidence(): EvidenceRecord {
    return ersEvidence
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (tstEvidence != null)        {
            return new DERTaggedObject(false, 0, tstEvidence) {
    }
    if (ersEvidence != null)        {
            return new DERTaggedObject(false, 1, ersEvidence) {
    }
    return DERTaggedObject(false, 2, otherEvidence)
    }

}