// CanonicalOutputStream.cj — 自动翻译
// 源: org.bouncycastle.mime.CanonicalOutputStream
// 模块: bouncycastle::mime

use bouncycastle::mime::smime::SMimeParserContext
use std::io

class CanonicalOutputStream {

    public func write(i: Int64) {
    if (is7Bit)        {
            if (i == '\r')
            {
                out.write(newline);
            }
            else if (i == '\n')
            {
                if (lastb != '\r')
                {
                    out.write(newline);
                }
            }
            else
            {
                out.write(i) {
        ;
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