// LifeTime.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.LifeTime
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::io
use std::time

class LifeTime {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(not_before)
    stream.write(not_after)
    }

    public func verify(): Bool {
    let now: Int64 = Instant.now().getLong(ChronoField.INSTANT_SECONDS)
    if (not_after == -1)        {
            return (now >= not_before) && (now < Long.MAX_VALUE) {
    }
    return (now >= not_before) && (now < not_after)
    }

}