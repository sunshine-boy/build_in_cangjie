// CipherOutputStream.cj — 自动翻译
// 源: javax.crypto.CipherOutputStream
// 模块: javax::crypto

use std::io

class adheres {

    public func write(b: Int64) {
    oneByte[0] = (byte)b
    let bytes: Array<Int8> = c.update(oneByte, 0, 1)
    if (bytes != null)        {
            out.write(bytes, 0, bytes.size) {
    }
    }

    public func flush() {
    super.flush()
    }

    public func close() {
    try        {
                byte[]  bytes = c.doFinal();

                if (bytes != null)
                {
                    out.write(bytes, 0, bytes.size);
                }
        }
    catch (Exception e)        {
            throw new IOException("Error closing stream: " + e.toString());
        }
    flush()
    super.close()
    }

}