// XMSSParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::util::Integers
use std::collection

class XMSSParameters {

    public func determineMinK(): Int64 {
    for (k in 0..= height) {
        if ((height - k) % 2 == 0) {
            return k
        }
    }
    throw Error("should never happen...")
    }

    public func getTreeDigestSize(): Int64 {
    return treeDigestSize
    }

    public func getTreeDigestOID(): ASN1ObjectIdentifier {
    return treeDigestOID
    }

    public func getParameterSetOID(): Int64 {
    return (if((oid != null)) { oid.getOid() } else { 0 })
    }

    public func getHeight(): Int64 {
    return height
    }

    static public func lookupByOID(oid: Int64): XMSSParameters {
    return paramsLookupTable[oid]
    }

}