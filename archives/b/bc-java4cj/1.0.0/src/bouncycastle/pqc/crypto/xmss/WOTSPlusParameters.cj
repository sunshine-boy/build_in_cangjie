// WOTSPlusParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.WOTSPlusParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::Digest

class WOTSPlusParameters {

    public func getOid(): XMSSOid {
    return oid
    }

    public func getTreeDigestSize(): Int64 {
    return digestSize
    }

    public func getWinternitzParameter(): Int64 {
    return winternitzParameter
    }

    public func getLen(): Int64 {
    return len
    }

    public func getLen1(): Int64 {
    return len1
    }

    public func getLen2(): Int64 {
    return len2
    }

    public func getTreeDigest(): ASN1ObjectIdentifier {
    return treeDigest
    }

}