// Times.cj — 自动翻译
// 源: org.bouncycastle.util.Times
// 模块: bouncycastle::util

class Times {

    static public func nanoTime(): Int64 {
    return NANOS_PER_MILLI * time()
    }

}