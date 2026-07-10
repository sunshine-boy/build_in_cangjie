// GroupSecrets.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.GroupSecrets
// 模块: bouncycastle::mls::codec

use std::collection
use std::io

class GroupSecrets {

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(joiner_secret)
    stream.writeOptional(path_secret)
    stream.writeList(psks)
    }

}