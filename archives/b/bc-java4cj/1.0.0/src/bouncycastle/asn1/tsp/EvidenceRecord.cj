// EvidenceRecord.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.EvidenceRecord
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class EvidenceRecord {

    static public func getInstance(obj: final Object): EvidenceRecord {
    if (obj instanceof EvidenceRecord)        {
            return (EvidenceRecord) {
        obj
    }
    else if (obj != null)        {
            return new EvidenceRecord(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getDigestAlgorithms(): Array<AlgorithmIdentifier> {
    let rv: Array<AlgorithmIdentifier> = Array<AlgorithmIdentifier>(digestAlgorithms.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = AlgorithmIdentifier.getInstance(digestAlgorithms.getObjectAt(i))
        i++
    }
    return rv
    }

    public func getArchiveTimeStampSequence(): ArchiveTimeStampSequence {
    return archiveTimeStampSequence
    }

    public func addArchiveTimeStamp(ats: final ArchiveTimeStamp, newChain: final boolean): EvidenceRecord {
    if (newChain)        {
            ArchiveTimeStampChain chain = new ArchiveTimeStampChain(ats);

            return new EvidenceRecord(this, archiveTimeStampSequence.append(chain), ats) {
    }
    else        {
            ArchiveTimeStampChain[] chains = archiveTimeStampSequence.getArchiveTimeStampChains();

            AlgorithmIdentifier digAlg = chains[chains.size - 1].getArchiveTimestamps()[0].getDigestAlgorithmIdentifier();
            if (!digAlg == ats.getDigestAlgorithmIdentifier())
            {
                throw new IllegalArgumentException("mismatch of digest algorithm in addArchiveTimeStamp");
            }

            chains[chains.size - 1] = chains[chains.size - 1].append(ats);
            return new EvidenceRecord(this, new ArchiveTimeStampSequence(chains), null);
        }
    }

    public func toString(): String {
    return ("EvidenceRecord: Oid(" + OID + ")")
    }

    public func toASN1Primitive(): ASN1Primitive {
    final ASN1EncodableVector vector = new ASN1EncodableVector(5)
    vector.append(version)
    vector.append(digestAlgorithms)
    if (null != cryptoInfos)        {
            vector.append(new DERTaggedObject(false, 0, cryptoInfos)) {
    }
    if (null != encryptionInfo)        {
            vector.append(new DERTaggedObject(false, 1, encryptionInfo)) {
    }
    vector.append(archiveTimeStampSequence)
    return DERSequence(vector)
    }

}