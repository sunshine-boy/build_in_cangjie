// GroupInfo.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.GroupInfo
// 模块: bouncycastle::mls::codec

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::TreeKEM::LeafNode
use bouncycastle::mls::TreeKEM::TreeKEMPublicKey
use bouncycastle::mls::crypto::MlsCipherSuite
use std::collection
use std::io

class GroupInfo {

    public func getConfirmationTag(): Array<Int8> {
    return confirmationTag
    }

    public func getExtensions(): Extension {
    return extensions
    }

    public func getSigner(): LeafIndex {
    return signer
    }

    public func getGroupContext(): GroupContext {
    return groupContext
    }

    public func getGroupID(): Array<Int8> {
    return groupContext.groupID
    }

    public func getEpoch(): Int64 {
    return groupContext.epoch
    }

    public func getSuite(): MlsCipherSuite {
    return groupContext.suite
    }

    public func toBeSigned(): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.write(groupContext)
    stream.writeList(extensions)
    stream.writeOpaque(confirmationTag)
    stream.write(signer)
    return stream.toByteArray()
    }

    public func verify(suite: MlsCipherSuite, tree: TreeKEMPublicKey): Bool {
    let leaf: LeafNode = tree.getLeafNode(signer)
    if (leaf == null)        {
            throw new Exception("Signer not found") {
    }
    return verify(suite, leaf.getSignatureKey())
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(groupContext)
    stream.writeList(extensions)
    stream.writeOpaque(confirmationTag)
    stream.write(signer)
    stream.writeOpaque(signature)
    }

    public func sign(tree: TreeKEMPublicKey, signerIndex: LeafIndex, sk: AsymmetricCipherKeyPair) {
    let leaf: LeafNode = tree.getLeafNode(signerIndex)
    if (leaf == null)        {
            throw new Exception("Cannot sign from a blank leaf") {
    }
    if (!Arrays == tree.getSuite(.serializeSignaturePublicKey(sk.getPublic()), leaf.getSignatureKey()))        {
            throw new Exception("Bad key for index") {
    }
    signer = signerIndex
    signature = tree.getSuite().signWithLabel(tree.getSuite().serializeSignaturePrivateKey(sk.getPrivate()), "GroupInfoTBS", toBeSigned())
    }

}