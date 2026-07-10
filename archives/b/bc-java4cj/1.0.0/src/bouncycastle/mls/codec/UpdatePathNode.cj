// UpdatePathNode.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.UpdatePathNode
// 模块: bouncycastle::mls::codec

use std::collection
use std::io

class UpdatePathNode {

    public func getEncryptionKey(): Array<Int8> {
    return encryption_key
    }

    public func getEncryptedPathSecret(): HPKECiphertext {
    return encrypted_path_secret
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(encryption_key)
    stream.writeList(encrypted_path_secret)
    }

}