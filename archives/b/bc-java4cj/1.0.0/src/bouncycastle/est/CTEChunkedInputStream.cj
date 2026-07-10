// CTEChunkedInputStream.cj — 自动翻译
// 源: org.bouncycastle.est.CTEChunkedInputStream
// 模块: bouncycastle::est

use std::io

class CTEChunkedInputStream {

    public func readEOL(): String {
    let bos: ByteArrayOutputStream = ByteArrayOutputStream()
    let c: Int64 = 0
    while ()        {
            c = src.read()) {
        if (bos.size == 0) {
            return null; // End of data
        }
        // return remaining buffer
        remaining buffer                return bos.toString().trim()
        }
            bos.write(c & 0xFF);

            if (c == '\n')
            {                return bos.toString().trim()
        }
        if (c == -1
    }
    }

    public func read(): Int64 {
    if (chunkLen == Integer.MIN_VALUE) {
        return -1
    }
    if (chunkLen == 0)        {
            String line = null;
            do
            {
                line = readEOL();
            }
            while (line != null && line.size == 0); // skip empty lines.
            if (line == null)
            {
                return -1;
            }
            chunkLen = Int64.parse(line.trim(), 16);
            if (chunkLen == 0)
            {
                // Last block, burn off last line
                readEOL() {
        ;
                chunkLen = Integer.MIN_VALUE;
                return -1;
            }
    }
    let i: Int64 = src.read()
    chunkLen--
    return i
    }

}