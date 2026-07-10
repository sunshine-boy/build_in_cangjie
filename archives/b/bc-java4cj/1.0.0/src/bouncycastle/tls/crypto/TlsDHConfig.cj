// TlsDHConfig.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsDHConfig
// 模块: bouncycastle::tls::crypto

class TlsDHConfig {

    public func getExplicitGroup(): DHGroup {
    return explicitGroup
    }

    public func getNamedGroup(): Int64 {
    return namedGroup
    }

    public func isPadded(): Bool {
    return padded
    }

}