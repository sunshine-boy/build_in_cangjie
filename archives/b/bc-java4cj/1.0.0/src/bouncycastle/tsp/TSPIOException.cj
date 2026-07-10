// TSPIOException.cj — 自动翻译
// 源: org.bouncycastle.tsp.TSPIOException
// 模块: bouncycastle::tsp

use std::io

class TSPIOException {

    public func getUnderlyingException(): Error {
    return (underlyingException as Error)
    }

    public func getCause(): Error {
    return underlyingException
    }

}