// MTCLog.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCLog
// 模块: bouncycastle::cert::plants

use bouncycastle::util::Arrays

class MTCLog {

    public func getCa(): MTCCertAuth {
    return ca
    }

    public func getLogNumber(): Int64 {
    return logNumber
    }

    public func getStart(): Int64 {
    return start
    }

    public func getEnd(): Int64 {
    return end
    }

    public func getLogId(): Array<Int8> {
    return ca.logId(logNumber)
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof MTCLog)) {
        return false
    }
    let other: MTCLog = (o as MTCLog)
    return logNumber == other.logNumber            && start == other.start            && end == other.end            && Arrays.areEqual(ca.getCaId(), other.ca.getCaId())
    }

    public func hashCode(): Int64 {
    let h: Int64 = Arrays.hashCode(ca.getCaId())
    h = 31 * h + (int)(logNumber ^ (logNumber >>> 32))
    h = 31 * h + (int)(start ^ (start >>> 32))
    h = 31 * h + (int)(end ^ (end >>> 32))
    return h
    }

    public func toString(): String {
    return "MTCLog{ca=" + ca.getDottedCaId() + ", log=" + logNumber            + ", [" + start + ", " + end + ")}"
    }

}