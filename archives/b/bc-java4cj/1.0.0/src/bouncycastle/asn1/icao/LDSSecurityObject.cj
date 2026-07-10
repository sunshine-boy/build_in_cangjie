// LDSSecurityObject.cj — 自动翻译
// 源: org.bouncycastle.asn1.icao.LDSSecurityObject
// 模块: bouncycastle::asn1::icao

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class LDSSecurityObject {

    static public func getInstance(obj: Any): LDSSecurityObject {
    if (obj instanceof LDSSecurityObject)        {
            return (LDSSecurityObject) {
        obj
    }
    else if (obj != null)        {
            return new LDSSecurityObject(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func checkDatagroupHashSeqSize(size: Int64) {
    if ((size < 2) || (size > ub_DataGroups))        {
            throw new IllegalArgumentException("wrong size in DataGroupHashValues : not in (2.." + ub_DataGroups + ")") {
    }
    }

    public func getVersion(): Int64 {
    return version.intValueExact()
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return digestAlgorithmIdentifier
    }

    public func getDatagroupHash(): Array<DataGroupHash> {
    return copy(datagroupHash)
    }

    public func getVersionInfo(): LDSVersionInfo {
    return versionInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(4)
    seq.append(version)
    seq.append(digestAlgorithmIdentifier)
    seq.append(new DERSequence(datagroupHash))
    if (versionInfo != null)        {
            seq.add(versionInfo) {
    }
    return DERSequence(seq)
    }

    public func copy(dgHash: Array<DataGroupHash>): Array<DataGroupHash> {
    let rv: Array<DataGroupHash> = Array<DataGroupHash>(dgHash.size)
    Array::copyOf(dgHash,  rv.size)
    return rv
    }

}