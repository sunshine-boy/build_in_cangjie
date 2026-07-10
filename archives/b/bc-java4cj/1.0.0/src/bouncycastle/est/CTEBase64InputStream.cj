// CTEBase64InputStream.cj — 自动翻译
// 源: org.bouncycastle.est.CTEBase64InputStream
// 模块: bouncycastle::est

use bouncycastle::util::Exceptions
use bouncycastle::util::encoders::Base64
use std::io

class CTEBase64InputStream {

    public func write(b: Int64) {
    data[wp++] = (byte)b
    }

    public func pullFromSrc(): Int64 {
    let j: Int64 = 0
    let c: Int64 = 0
    while (true) {
        if (max != null)            {
                if (this.read > this.max) {
            return -1;
                }
        }
        j = src.read()
        // * RFC2045 All line breaks or other characters not
             * found in Table 1 must be ignored by decoding software.
             * https://tools.ietf.org/html/rfc2045#section-6.8
             * This uses the line brakes to to stop reading data and to decode a chunk.
        // if (j >= 33 || (j == '\r' || j == '\n'))            {
                if (c >= rawBuf.length)
                {
                    throw new IOException("Content Transfer Encoding, base64 line length > 1024");
                }
                rawBuf[c++] = (byte)j;
                read += 1;
            }
        else if (j >= 0)            {
                read += 1;
            }
        if (!(j > -1 && c < rawBuf.size && j != 10)) {
            break
        }
    }
    if (c > 0)        {
            try
            {
                Base64.decode(rawBuf, 0, c, dataOutputStream);
            }
            catch (Exception ex)
            {
                throw Exceptions.ioException("Decode Base64 Content-Transfer-Encoding: " + ex, ex) {
        ;
            }
    }
    else        {
            if (j == -1)
            {
                return -1;
            }
        }
    return wp
    }

    public func read(): Int64 {
    // When we have read up to the write pointer (wp) pull some more.
    me more.        if (rp == wp)        {
            rp = 0;
            wp = 0;
            int i = pullFromSrc();
            if (i == -1)
            {
                return i;
            }
        }
    return data[rp++] & 0xFF
    }

    public func close() {
    src.close()
    }

}