// PGPLiteralDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPLiteralDataGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::PacketTags
use bouncycastle::util::Strings
use std::collection
use std::io

class PGPLiteralDataGenerator {

    public func writeHeader(out: OutputStream, format: Rune, encName: Array<Int8>, modificationTime: Int64) {
    out.write(format)
    out.write((byte)encName.size)
    var i = 0
    while (i != encName.size) {
        out.write(encName[i])
        i++
    }
    let modDate: Int64 = modificationTime / 1000
    out.write((byte)(modDate >> 24))
    out.write((byte)(modDate >> 16))
    out.write((byte)(modDate >> 8))
    out.write((byte)(modDate))
    }

    public func open(out: OutputStream, format: Rune, name: String, length: Int64, modificationTime: Date): OutputStream {
    if (pkOut != null)        {
            throw new IllegalStateException("generator already in open state") {
    }
    let encName: Array<Int8> = Strings.toUTF8ByteArray(name)
    pkOut = new BCPGOutputStream(out, PacketTags.LITERAL_DATA, length + 2 + encName.size + 4, oldFormat)
    writeHeader(pkOut, format, encName, modificationTime.timestamp())
    return WrappedGeneratorStream(pkOut, this)
    }

    public func close() {
    if (pkOut != null)        {
            pkOut.finish();
            pkOut.flush() {
        ;
            pkOut = null
    }
    }

}