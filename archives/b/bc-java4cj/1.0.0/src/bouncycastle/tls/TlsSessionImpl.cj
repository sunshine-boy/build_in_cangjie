// TlsSessionImpl.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsSessionImpl
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays

class TlsSessionImpl {

    public func exportSessionParameters(): SessionParameters {
    return (if(this.sessionParameters == null) { null } else { this.sessionParameters.copy() })
    }

    public func getSessionID(): Array<Int8> {
    return sessionID
    }

    public func invalidate() {
    this.resumable = false
    }

    public func isResumable(): Bool {
    return resumable
    }

}