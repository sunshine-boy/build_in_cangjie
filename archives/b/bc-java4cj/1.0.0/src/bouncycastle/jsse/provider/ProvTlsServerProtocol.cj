// ProvTlsServerProtocol.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvTlsServerProtocol
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::TlsServerProtocol
use std::io

class ProvTlsServerProtocol {

    public func closeConnection() {
    closeable.close()
    }

}