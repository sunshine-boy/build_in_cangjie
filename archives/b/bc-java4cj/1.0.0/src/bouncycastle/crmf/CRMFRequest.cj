// CRMFRequest.cj — 自动翻译
// 源: org.bouncycastle.crmf.CRMFRequest
// 模块: bouncycastle::crmf

use std::io

class CRMFRequest {

    public func setControls(controls: Array<Int8>) {
    this.controls = controls
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    out.write(certReq)
    if (controls != null) { out.write(controls.size); out.write(controls) {
    }
    return out.toByteArray()
    }

}