// GroupContext.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.GroupContext
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::crypto::MlsCipherSuite
use std::collection
use std::io

class GroupContext {

    public func getTreeHash(): Array<Int8> {
    return treeHash
    }

    public func getConfirmedTranscriptHash(): Array<Int8> {
    return confirmedTranscriptHash
    }

    public func getExtensions(): Extension {
    return extensions
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(version)
    stream.write(ciphersuite)
    stream.writeOpaque(groupID)
    stream.write(epoch)
    stream.writeOpaque(treeHash)
    stream.writeOpaque(confirmedTranscriptHash)
    stream.writeList(extensions)
    }

}