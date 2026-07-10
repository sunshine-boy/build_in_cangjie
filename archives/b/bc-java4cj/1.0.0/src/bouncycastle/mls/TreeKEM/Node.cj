// Node.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.Node
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::NodeType
use std::io

class Node {

    public func getParentHash(): Array<Int8> {
    match (nodeType) {
        case leaf =>
        return leafNode.parent_hash
        case parent =>
        return parentNode.parentHash
    }
    return null
    }

    public func getPublicKey(): Array<Int8> {
    match (nodeType) {
        case leaf =>
        return leafNode.encryption_key
        case parent =>
        return parentNode.encryptionKey
    }
    return null
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(nodeType)
    match (nodeType)        {
        case leaf:
            stream.write(leafNode);
            break;
        case parent:
            stream.write(parentNode) {
    }
    }

}