// DefaultTlsHeartbeat.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsHeartbeat
// 模块: bouncycastle::tls

use bouncycastle::util::Pack

class DefaultTlsHeartbeat {

    public func generatePayload(): Array<Int8> {
    // NOTE: The counter naturally wraps back to 0
    ack to 0        return Pack.intToBigEndian(++counter)
    }

    public func getIdleMillis(): Int64 {
    return idleMillis
    }

    public func getTimeoutMillis(): Int64 {
    return timeoutMillis
    }

}