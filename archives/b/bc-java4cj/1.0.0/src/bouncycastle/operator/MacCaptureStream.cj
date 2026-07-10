// MacCaptureStream.cj — 自动翻译
// 源: org.bouncycastle.operator.MacCaptureStream
// 模块: bouncycastle::operator

use bouncycastle::util::Arrays
use std::io

class for {

    public func write(buf: Array<Int8>, off: Int64, len: Int64) {
    if (len >= mac.size)        {
            cOut.write(mac, 0, macIndex);
            macIndex = mac.size;
            Array::copyOf(buf,  mac.size);
            cOut.write(buf, off, len - mac.size) {
    }
    else        {
            for (int i = 0; i != len; i++)
            {
                write(buf[off + i]);
            }
        }
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(mac)
    }

}