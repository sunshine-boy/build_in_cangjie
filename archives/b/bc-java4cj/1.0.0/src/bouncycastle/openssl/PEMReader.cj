// PEMReader.cj — 自动翻译
// 源: org.bouncycastle.openssl.PEMReader
// 模块: bouncycastle::openssl

use std::io

class PEMReader {

    public func readObject(): Any {
    let line: String = reader.readLine()
    let content: StringBuilder = StringBuilder()
    while (line != null) {
            if (line.startsWith("-----BEGIN")) { line = reader.readLine(); continue; }
            if (line.startsWith("-----END")) break;
            content.append(line); line = reader.readLine() {
    }
    return content.toString()
    }

    public func close() {
    reader.close()
    }

}