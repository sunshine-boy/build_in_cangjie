// Exceptions.cj — 自动翻译
// 源: org.bouncycastle.util.Exceptions
// 模块: bouncycastle::util

use std::io

class Exceptions {

    static public func illegalArgumentException(message: String, cause: Error): Error {
    return (new IllegalArgumentException(message).initCause(cause) as Error)
    }

    static public func illegalStateException(message: String, cause: Error): Error {
    return (new IllegalStateException(message).initCause(cause) as Error)
    }

    static public func ioException(message: String, cause: Error): IOException {
    return (new IOException(message).initCause(cause) as IOException)
    }

}