// PackedDate.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.PackedDate
// 模块: bouncycastle::asn1::eac

use bouncycastle::util::Arrays

class PackedDate {

    public func convert(sTime: String): Array<Int8> {
    let digs: Array<Rune> = sTime.toArray()
    let date: Array<Int8> = Array<Int8>(6)
    var i = 0
    while (i != 6) {
        date[i] = (byte)(digs[i] - '0')
        i++
    }
    return date
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(time)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PackedDate)) {
        return false
    }
    let other: PackedDate = (o as PackedDate)
    return Arrays.areEqual(time, other.time)
    }

    public func toString(): String {
    let dateC: Array<Rune> = Array<Rune>(time.size)
    var i = 0
    while (i != dateC.size) {
        dateC[i] = (char)((time[i] & 0xff) + '0')
        i++
    }
    return String(dateC)
    }

    public func getEncoding(): Array<Int8> {
    return time
    }

}