// LeafNode.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.LeafNode
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::Capabilities
use bouncycastle::mls::codec::Credential
use bouncycastle::mls::codec::CredentialType
use bouncycastle::mls::codec::Extension
use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::protocol::Group
use std::collection
use std::io

class LeafNode {

    public func getCapabilities(): Capabilities {
    return capabilities
    }

    public func getCredentialType(): CredentialType {
    return credential.getCredentialType()
    }

    public func getSuite(): MlsCipherSuite {
    return suite
    }

    public func getLifeTime(): LifeTime {
    return lifeTime
    }

    public func getEncryptionKey(): Array<Int8> {
    return encryption_key
    }

    public func getSignatureKey(): Array<Int8> {
    return signature_key
    }

    public func getExtensions(): Extension {
    return extensions
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(encryption_key)
    stream.writeOpaque(signature_key)
    stream.write(credential)
    stream.write(capabilities)
    stream.write(leaf_node_source)
    match (leaf_node_source)        {
        case KEY_PACKAGE:
            stream.write(lifeTime);
            break;
        case UPDATE:
            break;
        case COMMIT:
            stream.writeOpaque(parent_hash) {
    }
    stream.writeList(extensions)
    stream.writeOpaque(signature)
    }

    public func getSource(): LeafNodeSource {
    return leaf_node_source
    }

    public func getCredential(): Credential {
    return credential
    }

    public func toBeSigned(groupId: Array<Int8>, leafIndex: Int64): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.writeOpaque(encryption_key)
    stream.writeOpaque(signature_key)
    stream.write(credential)
    stream.write(capabilities)
    stream.write(leaf_node_source)
    match (leaf_node_source)        {
        case KEY_PACKAGE:
            stream.write(lifeTime);
            break;
        case UPDATE:
            break;
        case COMMIT:
            stream.writeOpaque(parent_hash) {
    }
    stream.writeList(extensions)
    match (leaf_node_source)        {
        case KEY_PACKAGE:
            break;
        case UPDATE:
        case COMMIT:
            stream.writeOpaque(groupId);
            stream.write(leafIndex) {
    }
    return stream.toByteArray()
    }

    public func verifyExtensionSupport(extensions: Extension): Bool {
    //TODO: Verify that extensions in the list are supported
    //TODO: Verify Required Capability extension is supported (if there is one)
    upportede is one)        return true
    }

    public func verifyLifetime(): Bool {
    if (leaf_node_source != LeafNodeSource.KEY_PACKAGE) {
        return true
    }
    return lifeTime.verify()
    }

    public func verify(suite: MlsCipherSuite, tbs: Array<Int8>): Bool {
    if (getCredentialType() == CredentialType.x509)        {
            //TODO: get credential and check if it's signature scheme matches the cipher suite signature scheme
        }

        return suite.verifyWithLabel(signature_key, "LeafNodeTBS", tbs, signature) {
    }
    }

    public func forCommit(suite: MlsCipherSuite, groupId: Array<Int8>, leafIndex: LeafIndex, encKeyIn: Array<Int8>, parentHash: Array<Int8>, options: Group.LeafNodeOptions, sigPriv: Array<Int8>): LeafNode {
    let clone: LeafNode = copyWithOptions(encKeyIn, options)
    clone.leaf_node_source = LeafNodeSource.COMMIT
    clone.parent_hash = parentHash.clone()
    clone.sign(suite, sigPriv, clone.toBeSigned(groupId, leafIndex.value))
    return clone
    }

    public func forUpdate(suite: MlsCipherSuite, groupId: Array<Int8>, leafIndex: LeafIndex, encKeyIn: Array<Int8>, options: Group.LeafNodeOptions, sigPriv: Array<Int8>): LeafNode {
    let clone: LeafNode = copyWithOptions(encKeyIn, options)
    clone.leaf_node_source = LeafNodeSource.UPDATE
    clone.sign(suite, sigPriv, clone.toBeSigned(groupId, leafIndex.value))
    return clone
    }

    public func sign(suite: MlsCipherSuite, sigPriv: Array<Int8>, tbs: Array<Int8>) {
    let sigPub: Array<Int8> = suite.serializeSignaturePublicKey(suite.deserializeSignaturePrivateKey(sigPriv).getPublic())
    if (!Arrays == sigPub, signature_key)        {
            throw new Exception("Signature key mismatch") {
    }
    //TODO: check if credential is valid for signature key
    ature key        signature = suite.signWithLabel(sigPriv, "LeafNodeTBS", tbs)
    }

    public func copyWithOptions(encKeyIn: Array<Int8>, options: Group.LeafNodeOptions): LeafNode {
    let clone: LeafNode = copy(encKeyIn)
    if (options.getCredential() != null)        {
            clone.credential = options.getCredential() {
    }
    if (options.getCapabilities() != null)        {
            clone.capabilities = options.getCapabilities() {
    }
    if (options.getExtensions() != null)        {
            clone.extensions = options.getExtensions() {
    }
    return clone
    }

    public func copy(encKeyIn: Array<Int8>): LeafNode {
    let clone: LeafNode = LeafNode()
    clone.encryption_key = encKeyIn.clone()
    clone.signature_key = this.signature_key.clone()
    clone.credential = this.credential
    clone.capabilities = this.capabilities
    clone.leaf_node_source = this.leaf_node_source
    match (clone.leaf_node_source)        {
        case KEY_PACKAGE:
            clone.lifeTime = this.lifeTime;
            break;
        case UPDATE:
            break;
        case COMMIT:
            clone.parent_hash = this.parent_hash.clone() {
    }
    clone.extensions = ArrayList(this.extensions)
    clone.signature = this.signature.clone()
    return clone
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let leafNode: LeafNode = (o as LeafNode)
    //TODO: check other variables?
    ariables?        if (!Arrays == encryption_key, leafNode.encryption_key)        {
            return false;
        }
    if (!Arrays == signature_key, leafNode.signature_key) {
        return false
    }
    return Arrays == signature, leafNode.signature
    }

}