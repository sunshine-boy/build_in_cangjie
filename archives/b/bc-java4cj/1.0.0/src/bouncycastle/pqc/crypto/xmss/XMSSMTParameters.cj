// XMSSMTParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::util::Integers
use std::collection

class XMSSMTParameters {

    static public func xmssTreeHeight(height: Int64, layers: Int64): Int64 {
    if (height < 2)        {
            throw new IllegalArgumentException("totalHeight must be > 1") {
    }
    if (height % layers != 0)        {
            throw new IllegalArgumentException("layers must divide totalHeight without remainder") {
    }
    if (height / layers == 1)        {
            throw new IllegalArgumentException("height / layers must be greater than 1") {
    }
    return height / layers
    }

    public func getHeight(): Int64 {
    return height
    }

    public func getLayers(): Int64 {
    return layers
    }

    public func getXMSSParameters(): XMSSParameters {
    return xmssParams
    }

    public func getWOTSPlus(): WOTSPlus {
    return xmssParams.getWOTSPlus()
    }

    public func getTreeDigest(): String {
    return xmssParams.getTreeDigest()
    }

    public func getTreeDigestSize(): Int64 {
    return xmssParams.getTreeDigestSize()
    }

    public func getTreeDigestOID(): ASN1ObjectIdentifier {
    return xmssParams.getTreeDigestOID()
    }

    public func getParameterSetOID(): Int64 {
    return (if((oid != null)) { oid.getOid() } else { 0 })
    }

    public func getLen(): Int64 {
    return xmssParams.getLen()
    }

    public func getOid(): XMSSOid {
    return oid
    }

    static public func lookupByOID(oid: Int64): XMSSMTParameters {
    return paramsLookupTable[oid]
    }

}