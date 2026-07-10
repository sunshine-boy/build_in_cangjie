// GroupKeySet.cj — 自动翻译
// 源: org.bouncycastle.mls.GroupKeySet
// 模块: bouncycastle::mls

use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::TreeKEM::NodeIndex
use bouncycastle::mls::codec::ContentType
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use std::collection
use std::io
use std::security

class GroupKeySet {

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: GroupKeySet = (o as GroupKeySet)
    return secretSize == that.secretSize && suite == that.suite && encryptionSecretCommit == that.encryptionSecretCommit
    }

    public func get(contentType: ContentType, sender: LeafIndex, generation: Int64, reuseGuard: Array<Int8>): KeyGeneration {
    var chain: HashRatchet
    match (contentType)        {
        case APPLICATION:
            chain = applicationRatchet(sender);
            break;
        case PROPOSAL:
        case COMMIT:
            chain = handshakeRatchet(sender) {
    }
    let keys: KeyGeneration = chain[generation]
    ApplyReuseGuard(reuseGuard, keys.nonce)
    return keys
    }

    public func ApplyReuseGuard(guard: Array<Int8>, nonce: Array<Int8>) {
    for (i in 0..guard.size) {
        nonce[i] ^= guard[i]
    }
    }

    public func erase(contentType: ContentType, sender: LeafIndex, generation: Int64) {
    match (contentType)        {

        case APPLICATION:
            applicationRatchet(sender).erase(generation);
            break;
        case PROPOSAL:
        case COMMIT:
            handshakeRatchet(sender).erase(generation) {
    }
    }

    public func handshakeRatchet(sender: LeafIndex): HashRatchet {
    if (!handshakeRatchets.containsKey(sender))        {
            initRatchets(sender) {
    }
    return handshakeRatchets[sender]
    }

    public func applicationRatchet(sender: LeafIndex): HashRatchet {
    if (!applicationRatchets.containsKey(sender))        {
            initRatchets(sender) {
    }
    return applicationRatchets[sender]
    }

    public func hasLeaf(sender: LeafIndex): Bool {
    return secretTree.hasLeaf(sender)
    }

    public func next(): KeyGeneration {
    let key: Secret = nextSecret.deriveTreeSecret(suite, "key", nextGeneration, keySize)
    let nonce: Secret = nextSecret.deriveTreeSecret(suite, "nonce", nextGeneration, nonceSize)
    let secret: Secret = nextSecret.deriveTreeSecret(suite, "secret", nextGeneration, secretSize)
    let generation: KeyGeneration = KeyGeneration(nextGeneration, key, nonce)
    nextGeneration += 1
    nextSecret.consume()
    nextSecret = secret
    cache.put(generation.generation, generation)
    return generation
    }

}