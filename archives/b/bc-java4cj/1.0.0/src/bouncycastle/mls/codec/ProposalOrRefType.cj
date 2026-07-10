// ProposalOrRefType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ProposalOrRefType
// 模块: bouncycastle::mls::codec

use std::io

class ProposalOrRefType {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}