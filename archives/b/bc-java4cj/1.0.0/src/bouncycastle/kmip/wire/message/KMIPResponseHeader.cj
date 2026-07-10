// KMIPResponseHeader.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.message.KMIPResponseHeader
// 模块: bouncycastle::kmip::wire::message

use std::collection

class KMIPResponseHeader {

    public func getNonce(): KMIPNonce {
    return nonce
    }

    public func setNonce(nonce: KMIPNonce) {
    this.nonce = nonce
    }

    public func getServerHashedPassword(): Array<Int8> {
    return serverHashedPassword
    }

    public func setServerHashedPassword(serverHashedPassword: Array<Int8>) {
    this.serverHashedPassword = serverHashedPassword
    }

}