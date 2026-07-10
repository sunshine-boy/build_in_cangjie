// QuotedPrintableInputStream.cj — 自动翻译
// 源: org.bouncycastle.mime.encoding.QuotedPrintableInputStream
// 模块: bouncycastle::mime::encoding

use std::io

class QuotedPrintableInputStream {

    public func read(buf: Array<Int8>, bufOff: Int64, len: Int64): Int64 {
    let i: Int64 = 0
    while (i != len)        {
            int ch = this.read();
            if (ch < 0)
            {
                break;
            }
            buf[i + bufOff] = (byte) {
        ch
        i++
    }
    if (i == 0) {
        return -1
    }
    return i
    }

}