// ESTRequest.cj — 自动翻译
// 源: org.bouncycastle.est.ESTRequest
// 模块: bouncycastle::est

use std::collection
use std::io
use std::net

class ESTRequest {

    public func getMethod(): String {
    return method
    }

    public func getURL(): URL {
    return url
    }

    public func getHeaders(): String[]> {
    return (Map<String, String[]>)headers.clone()
    }

    public func getHijacker(): ESTHijacker {
    return hijacker
    }

    public func getClient(): ESTClient {
    return estClient
    }

    public func getListener(): ESTSourceConnectionListener {
    return listener
    }

    public func writeData(os: OutputStream) {
    if (data != null)        {
            os.write(data) {
    }
    }

}