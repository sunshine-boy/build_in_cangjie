// CRLFOutputStream.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.util.CRLFOutputStream
// 模块: bouncycastle::mail::smime::util

use std::io

class CRLFOutputStream {

    public func write(i: Int64) {
    if (i == '\r')        {
            out.write(newline) {
    }
    else if (i == '\n')        {
            if (lastb != '\r')
            {
                out.write(newline);
            }
        }
    else        {
           out.write(i);
        }
    lastb = i
    }

    public func writeln() {
    super.out.write(newline)
    }

}