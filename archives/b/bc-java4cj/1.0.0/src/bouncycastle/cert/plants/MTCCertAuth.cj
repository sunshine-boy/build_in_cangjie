// MTCCertAuth.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCCertAuth
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::MTCCertificationAuthority
use bouncycastle::util::Arrays
use std::math

class MTCCertAuth {

    public func getCaId(): Array<Int8> {
    return Arrays.clone(caId)
    }

    public func getDottedCaId(): String {
    return dottedCaId
    }

    public func getHashFunc(): MerkleTreeHash {
    return hashFunc
    }

    public func logId(logNumber: Int64): Array<Int8> {
    return TrustAnchorIDs.logId(caId, logNumber)
    }

    public func issuerName(): X500Name {
    return TrustAnchorIDs.issuerName(dottedCaId)
    }

    public func certSerial(logNumber: Int64, index: Int64): BigInt {
    return TrustAnchorIDs.certSerial(logNumber, index)
    }

    public func authorityInfo(minSerial: BigInt): MTCCertificationAuthority {
    return new MTCCertificationAuthority(            hashFunc.getAlgorithmIdentifier().getAlgorithm(), sigAlgOid, minSerial)
    }

}