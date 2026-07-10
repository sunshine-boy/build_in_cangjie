// PreSharedKeyID.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.PreSharedKeyID
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::crypto::Secret
use std::collection
use std::io

class PreSharedKeyID {

    static public func external(externalPSKID: Array<Int8>, pskNonce: Array<Int8>): PreSharedKeyID {
    let external: External = External(externalPSKID)
    return PreSharedKeyID(PSKType.EXTERNAL, external, null, pskNonce)
    }

    static public func resumption(resumptionPSKUsage: ResumptionPSKUsage, pskGroupID: Array<Int8>, pskEpoch: Int64, pskNonce: Array<Int8>): PreSharedKeyID {
    let resumptionVal: Resumption = Resumption(resumptionPSKUsage, pskGroupID, pskEpoch)
    return PreSharedKeyID(PSKType.RESUMPTION, null, resumptionVal, pskNonce)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(pskType)
    match (pskType)        {
        case EXTERNAL:
            stream.writeOpaque(external.externalPSKID.value());
            break;

        case RESUMPTION:
            stream.write(resumption.resumptionPSKUsage);
            stream.writeOpaque(resumption.pskGroupID);
            stream.write(resumption.pskEpoch) {
    }
    stream.writeOpaque(pskNonce)
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let pskid: PreSharedKeyID = (o as PreSharedKeyID)
    if (pskid.pskType != pskType) {
        return false
    }
    match (pskType)        {
        case EXTERNAL:
            return Arrays == pskid.external.externalPSKID.value(, external.externalPSKID.value());
        case RESUMPTION:
            return Arrays == pskid.resumption.pskGroupID, resumption.pskGroupID && (pskid.resumption.pskEpoch == resumption.pskEpoch) {
    }
    return false
    }

}