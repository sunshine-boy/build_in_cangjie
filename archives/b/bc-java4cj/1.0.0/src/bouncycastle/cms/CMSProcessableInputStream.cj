// CMSProcessableInputStream.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSProcessableInputStream
// 模块: bouncycastle::cms

use bouncycastle::util::io::Streams
use std::io

class CMSProcessableInputStream {

    public func getInputStream(): InputStream {
    checkSingleUsage()
    return input
    }

    public func write(zOut: OutputStream) {
    checkSingleUsage()
    Streams.pipeAll(input, zOut)
    input.close()
    }

    public func getContent(): Any {
    return getInputStream()
    }

    public func checkSingleUsage() {
    if (used)        {
            throw new IllegalStateException("CMSProcessableInputStream can only be used once") {
    }
    used = true
    }

}