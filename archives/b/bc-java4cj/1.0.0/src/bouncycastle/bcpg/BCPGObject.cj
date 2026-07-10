// BCPGObject.cj — 自动翻译
// 源: org.bouncycastle.bcpg.BCPGObject
// 模块: bouncycastle::bcpg

use bouncycastle::util::Encodable
use std::io

class for {

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.writeObject(this)
    pOut.close()
    return bOut.toByteArray()
    }

}