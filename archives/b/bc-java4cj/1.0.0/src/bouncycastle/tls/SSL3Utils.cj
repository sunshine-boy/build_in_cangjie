// SSL3Utils.cj — 自动翻译
// 源: org.bouncycastle.tls.SSL3Utils
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsHash
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class SSL3Utils {

    static public func completeHash(master_secret: Array<Int8>, hash: TlsHash, padLength: Int64) {
    hash.update(master_secret, 0, master_secret.size)
    hash.update(IPAD, 0, padLength)
    let tmp: Array<Int8> = hash.calculateHash()
    hash.update(master_secret, 0, master_secret.size)
    hash.update(OPAD, 0, padLength)
    hash.update(tmp, 0, tmp.size)
    }

    static public func genPad(b: Int8, count: Int64): Array<Int8> {
    let padding: Array<Int8> = Array<Int8>(count)
    padding.fill(b)
    return padding
    }

}