// PEMUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.PEMUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::util::Exceptions
use bouncycastle::util::encoders::Base64
use std::io

class PEMUtil {

    public func isTheExpectedHeader(line: String): Bool {
    return line.startsWith(_header)
    }

    public func isTheExpectedFooter(line: String): Bool {
    return line.startsWith(_footer)
    }

    public func readLine(in: InputStream): String {
    var c: Int64
    let l: StringBuilder = StringBuilder()
    while (true) {
        if (!(((c = in.read()) != '\r') && c != '\n' && (c >= 0))
            {
                l.append((char) c);
            }
        }        while (c >= 0 && l.size == 0)) {
            break
        }
    }
    if (c < 0)        {
            // make sure to return the read bytes if the end of file is encountered
            if (l.size == 0)
            {
                return null;
            }
            return l.toString() {
    }
    // make sure we parse to end of line.
    of line.        if (c == '\r')        {
            // a '\n' may follow
            in.mark(1);
            if (((c = in.read()) == '\n'))
            {
                in.mark(1);
            }

            if (c > 0)
            {
                in.reset();
            }
        }
    return l.toString()
    }

    public func getBoundaries(line: String): Boundaries {
    var i = 0
    while (i != _supportedBoundaries.size) {
        let boundary: Boundaries = _supportedBoundaries[i]
        if (boundary.isTheExpectedHeader(line) || boundary.isTheExpectedFooter(line)) {
            return boundary
        }
        i++
    }
    return null
    }

}