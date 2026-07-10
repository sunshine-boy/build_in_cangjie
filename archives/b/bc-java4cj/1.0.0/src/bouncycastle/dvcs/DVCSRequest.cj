// DVCSRequest.cj — 自动翻译
// 源: org.bouncycastle.dvcs.DVCSRequest
// 模块: bouncycastle::dvcs

use std::io

class DVCSRequest {

    public func getRequestType(): Int64 {
    return requestType
    }

    public func getData(): Array<Int8> {
    return data
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    out.write(requestType)
    out.write(data.size)
    out.write(data)
    return out.toByteArray()
    }

    public func isCPD(): Bool {
    return requestType == CPD
    }

    public func isVSD(): Bool {
    return requestType == VSD
    }

}