// AnnotatedException.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.AnnotatedException
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::exception::ExtException

class AnnotatedException {

    public func getCause(): Error {
    return _underlyingException
    }

}