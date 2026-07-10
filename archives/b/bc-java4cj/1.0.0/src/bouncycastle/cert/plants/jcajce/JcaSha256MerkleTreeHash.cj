// JcaSha256MerkleTreeHash.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.jcajce.JcaSha256MerkleTreeHash
// 模块: bouncycastle::cert::plants::jcajce

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::plants::MerkleTreeHash
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Exceptions
use std::security

class JcaSha256MerkleTreeHash {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return ALG_ID
    }

    public func createDigest(): MessageDigest {
    try        {
            return helper.createDigest("SHA-256");
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to create SHA-256 digest: " + e.getMessage(), e);
        }
    }

    public func getHashSize(): Int64 {
    return hashSize
    }

    public func hashLeaf(entry: Array<Int8>): Array<Int8> {
    let digest: MessageDigest = createDigest()
    digest.update((byte)0x00)
    digest.update(entry, 0, entry.size)
    return digest.digest()
    }

    public func hashNode(left: Array<Int8>, right: Array<Int8>): Array<Int8> {
    let digest: MessageDigest = createDigest()
    digest.update((byte)0x01)
    digest.update(left, 0, left.size)
    digest.update(right, 0, right.size)
    return digest.digest()
    }

    public func hashRaw(data: Array<Int8>): Array<Int8> {
    let digest: MessageDigest = createDigest()
    digest.update(data, 0, data.size)
    return digest.digest()
    }

}