// BcSha256MerkleTreeHash.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.bc.BcSha256MerkleTreeHash
// 模块: bouncycastle::cert::plants::bc

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::plants::MerkleTreeHash
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest

class BcSha256MerkleTreeHash {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return ALG_ID
    }

    public func getHashSize(): Int64 {
    return new SHA256Digest().getDigestSize()
    }

    public func hashLeaf(entry: Array<Int8>): Array<Int8> {
    let digest: Digest = SHA256Digest()
    digest.update((byte)0x00)
    digest.update(entry, 0, entry.size)
    let out: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(out, 0)
    return out
    }

    public func hashNode(left: Array<Int8>, right: Array<Int8>): Array<Int8> {
    let digest: Digest = SHA256Digest()
    digest.update((byte)0x01)
    digest.update(left, 0, left.size)
    digest.update(right, 0, right.size)
    let out: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(out, 0)
    return out
    }

    public func hashRaw(data: Array<Int8>): Array<Int8> {
    let digest: Digest = SHA256Digest()
    digest.update(data, 0, data.size)
    let out: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(out, 0)
    return out
    }

}