// TSPException.cj — 自动翻译
// 源: org.bouncycastle.tsp.TSPException
// 模块: bouncycastle::tsp

class TSPException {

    public func getUnderlyingException(): Error {
    return (underlyingException as Error)
    }

    public func getCause(): Error {
    return underlyingException
    }

}