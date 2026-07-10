// ExtensionType.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ExtensionType
// 模块: bouncycastle::mls::codec

use std::io

class ExtensionType {

    public func writeTo(stream: MLSOutputStream) {
    //        if (value == GREASE.value)
    //        {
    //            stream.write(Grease.getGrease());
    //        }
    //        else
    //        {
    stream.write(value)
    //        }
    }

    public func getValue(): Int16 {
    return value
    }

}