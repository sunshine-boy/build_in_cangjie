// ESTRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.est.ESTRequestBuilder
// 模块: bouncycastle::est

use bouncycastle::util::Arrays
use std::net

class ESTRequestBuilder {

    public func withConnectionListener(listener: ESTSourceConnectionListener): ESTRequestBuilder {
    this.listener = listener
    return this
    }

    public func withHijacker(hijacker: ESTHijacker): ESTRequestBuilder {
    this.hijacker = hijacker
    return this
    }

    public func withURL(url: URL): ESTRequestBuilder {
    this.url = url
    return this
    }

    public func withData(data: Array<Int8>): ESTRequestBuilder {
    this.data = Arrays.clone(data)
    return this
    }

    public func addHeader(key: String, value: String): ESTRequestBuilder {
    headers.append(key, value)
    return this
    }

    public func setHeader(key: String, value: String): ESTRequestBuilder {
    headers[key] = value
    return this
    }

    public func withClient(client: ESTClient): ESTRequestBuilder {
    this.client = client
    return this
    }

    public func build(): ESTRequest {
    return ESTRequest(method, url, data, hijacker, listener, headers, client)
    }

}