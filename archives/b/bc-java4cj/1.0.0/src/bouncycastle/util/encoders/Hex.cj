// Hex.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Hex
// 模块: bouncycastle::util::encoders

class Hex {

    static public func toHexString(data: Array<Int8>): String {
    let sb: StringBuilder = StringBuilder(data.size * 2)
    for (b in data) {
        sb.append(HEX_DIGITS[(b >> 4) & 0x0f])
        sb.append(HEX_DIGITS[b & 0x0f])
    }
    return sb.toString()
    }

    static public func decode(hex: String): Array<Int8> {
    if (hex == null) {
        return null
    }
    let len: Int64 = hex.size
    let data: Array<Int8> = Array<Int8>(len / 2)
    for (i in 0..len) {
        data[i/2] = (byte) ((hex[i], 16 << 4)                               + hex[i+1], 16)
    }
    return data
    }

}