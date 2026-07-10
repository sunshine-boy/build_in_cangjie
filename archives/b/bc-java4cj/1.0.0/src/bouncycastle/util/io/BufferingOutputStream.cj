// BufferingOutputStream.cj — 自动翻译
// 源: org.bouncycastle.util.io.BufferingOutputStream
// 模块: bouncycastle::util::io

use bouncycastle::util::Arrays
use std::io

class BufferingOutputStream {

    public func write(bytes: Array<Int8>, offset: Int64, len: Int64) {
    if (len < buf.size - bufOff)        {
            System.arraycopy(bytes, offset, buf, bufOff, len) {
        ;
            bufOff += len
    }
    else        {
            int gap = buf.size - bufOff;

            Array::copyOf(bytes,  gap);
            bufOff += gap;

            flush();

            offset += gap;
            len -= gap;
            while (len >= buf.size)
            {
                other.write(bytes, offset, buf.size);
                offset += buf.size;
                len -= buf.size;
            }

            if (len > 0)
            {
                Array::copyOf(bytes,  len);
                bufOff += len;
            }
        }
    }

    public func flush() {
    other.write(buf, 0, bufOff)
    bufOff = 0
    buf.fill((byte)0)
    }

    public func close() {
    flush()
    other.close()
    }

}