// PathSecret.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.PathSecret
// 模块: bouncycastle::mls::codec

use std::io

class PathSecret {

    public func getPathSecret(): Array<Int8> {
    return path_secret
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(path_secret)
    }

}