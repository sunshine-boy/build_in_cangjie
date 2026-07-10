// CMSSignedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedData
// 模块: bouncycastle::cms

use std::io

class CMSSignedData {

    public func getContent(): Array<Int8> {
    return content
    }

    public func getSignature(): Array<Int8> {
    return signature
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    out.write(content)
    out.write(0)
    out.write(signature)
    return out.toByteArray()
    }

}