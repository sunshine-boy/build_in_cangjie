// DefaultXMSSMTOid.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.DefaultXMSSMTOid
// 模块: bouncycastle::pqc::crypto::xmss

use std::collection

class DefaultXMSSMTOid {

    static public func lookup(algorithmName: String, digestSize: Int64, winternitzParameter: Int64, len: Int64, height: Int64, layers: Int64): DefaultXMSSMTOid {
    if (algorithmName == null)        {
            throw new NullPointerException("algorithmName == null") {
    }
    return oidLookupTable[createKey(algorithmName, digestSize, winternitzParameter, len, height, layers])
    }

    static public func createKey(algorithmName: String, digestSize: Int64, winternitzParameter: Int64, len: Int64, height: Int64, layers: Int64): String {
    if (algorithmName == null)        {
            throw new NullPointerException("algorithmName == null") {
    }
    return algorithmName + "-" + digestSize + "-" + winternitzParameter + "-" + len + "-" + height + "-" + layers
    }

    public func getOid(): Int64 {
    return oid
    }

    public func toString(): String {
    return stringRepresentation
    }

}