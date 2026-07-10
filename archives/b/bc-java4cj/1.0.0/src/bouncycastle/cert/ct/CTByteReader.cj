// CTByteReader.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.CTByteReader
// 模块: bouncycastle::cert::ct

use bouncycastle::util::Arrays

class CTByteReader {

    public func ensure(n: Int64) {
    if (n < 0 || pos + n > end)        {
            throw new IllegalArgumentException("truncated CT structure: requested " + n
                + " bytes, only " + remaining() + " remain") {
    }
    }

}