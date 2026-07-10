// PEMUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PEMUtil
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::util::encoders::Base64
use std::io

class PEMUtil {

    public func readLine(in: InputStream): String {
    var c: Int64
    let l: StringBuilder = StringBuilder()
    while (true) {
        if (!(((c = in.read()) != '\r') && c != '\n' && (c >= 0))
            {
                if (c == '\r')
                {
                    continue;
                }

                l.append((char)c);
            }
        }        while (c >= 0 && l.size == 0)) {
            break
        }
    }
    if (c < 0) {
        return null
    }
    return l.toString()
    }

}