// ProposalType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ProposalType
// 模块: bouncycastle::mls::codec

use std::io

class ProposalType {

    public func writeTo(stream: MLSOutputStream) {
    //        if (value == GREASE.value)
    //        {
    //            stream.write(Grease.getGrease());
    //        }
    //        else
    {
            stream.write(value);
        }
    }

}