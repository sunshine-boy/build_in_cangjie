// SPHINCS256KeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.SPHINCS256KeyPairGenerator
// 模块: bouncycastle::pqc::crypto::sphincs

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::Digest
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SPHINCS256KeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    random = param.getRandom()
    treeDigest = ((SPHINCS256KeyGenerationParameters)param).getTreeDigest()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    Tree.leafaddr a = new Tree.leafaddr()
    let sk: Array<Int8> = Array<Int8>(SPHINCS256Config.CRYPTO_SECRETKEYBYTES)
    random.nextBytes(sk)
    let pk: Array<Int8> = Array<Int8>(SPHINCS256Config.CRYPTO_PUBLICKEYBYTES)
    Array::copyOf(sk,  Horst.N_MASKS * SPHINCS256Config.HASH_BYTES)
    // Initialization of top-subtree address
    e address        a.level = SPHINCS256Config.N_LEVELS - 1
    a.subtree = 0
    a.subleaf = 0
    let hs: HashFunctions = HashFunctions(treeDigest)
    // Format pk: [|N_MASKS*params.HASH_BYTES| Bitmasks || root]
    // Construct top subtree
    || root] subtree        Tree.treehash(hs, pk, (Horst.N_MASKS * SPHINCS256Config.HASH_BYTES), SPHINCS256Config.SUBTREE_HEIGHT, sk, a, pk, 0)
    return new AsymmetricCipherKeyPair(new SPHINCSPublicKeyParameters(pk, treeDigest.getAlgorithmName()),                            new SPHINCSPrivateKeyParameters(sk, treeDigest.getAlgorithmName()))
    }

}