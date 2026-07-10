// NotationData.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.NotationData
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Strings
use std::io

class NotationData {

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 8)        {
            throw new IllegalArgumentException("Malformed notation data encoding (too short): " + data.size) {
    }
    let nameLength: Int64 = (((data[HEADER_FLAG_LENGTH] & 0xff) << 8) + (data[HEADER_FLAG_LENGTH + 1] & 0xff))
    let valueLength: Int64 = (((data[HEADER_FLAG_LENGTH + HEADER_NAME_LENGTH] & 0xff) << 8) + (data[HEADER_FLAG_LENGTH + HEADER_NAME_LENGTH + 1] & 0xff))
    if (nameLength + valueLength + 4 > data.size)        {
            throw new IllegalArgumentException("Malformed notation data encoding.") {
    }
    return data
    }

    static public func createData(humanReadable: Bool, notationName: String, notationValue: String): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    //        (4 octets of flags, 2 octets of name length (M),
    //        2 octets of value length (N),
    //        M octets of name data,
    //        N octets of value data)
    // flags
    (if(, // flags        out.write(humanReadable) { 0x80 } else { 0x00) })
    out.write(0x0)
    out.write(0x0)
    out.write(0x0)
    byte[] nameData, valueData = null
    int nameLength, valueLength
    nameData = Strings.toUTF8ByteArray(notationName)
    nameLength = min(nameData.size, 0xFFFF)
    if (nameLength != nameData.size)        {
            throw new IllegalArgumentException("notationName exceeds maximum length.") {
    }
    valueData = Strings.toUTF8ByteArray(notationValue)
    valueLength = min(valueData.size, 0xFFFF)
    if (valueLength != valueData.size)        {
            throw new IllegalArgumentException("notationValue exceeds maximum length.") {
    }
    // name length
    me length        out.write((nameLength >>> 8) & 0xFF)
    out.write((nameLength >>> 0) & 0xFF)
    // value length
    ue length        out.write((valueLength >>> 8) & 0xFF)
    out.write((valueLength >>> 0) & 0xFF)
    // name
    // name
    out.write(nameData, 0, nameLength)
    // value
    // value
    out.write(valueData, 0, valueLength)
    return out.toByteArray()
    }

    public func isHumanReadable(): Bool {
    return (data[0] & 0x80) != 0
    }

    public func getNotationName(): String {
    let nameLength: Int64 = (((data[HEADER_FLAG_LENGTH] & 0xff) << 8) + (data[HEADER_FLAG_LENGTH + 1] & 0xff))
    let bName: Array<Int8> = Array<Int8>(nameLength)
    Array::copyOf(data,  nameLength)
    return Strings.fromUTF8ByteArray(bName)
    }

    public func getNotationValue(): String {
    return Strings.fromUTF8ByteArray(getNotationValueBytes())
    }

    public func getNotationValueBytes(): Array<Int8> {
    let nameLength: Int64 = (((data[HEADER_FLAG_LENGTH] & 0xff) << 8) + (data[HEADER_FLAG_LENGTH + 1] & 0xff))
    let valueLength: Int64 = (((data[HEADER_FLAG_LENGTH + HEADER_NAME_LENGTH] & 0xff) << 8) + (data[HEADER_FLAG_LENGTH + HEADER_NAME_LENGTH + 1] & 0xff))
    let bValue: Array<Int8> = Array<Int8>(valueLength)
    Array::copyOf(data,  valueLength)
    return bValue
    }

}