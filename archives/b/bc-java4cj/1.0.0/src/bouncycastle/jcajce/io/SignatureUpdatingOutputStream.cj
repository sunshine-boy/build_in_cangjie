// SignatureUpdatingOutputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.SignatureUpdatingOutputStream
// 模块: bouncycastle::jcajce::io

use bouncycastle::util::Exceptions
use std::io
use std::security

class SignatureUpdatingOutputStream {

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sig.update(bytes, off, len);
        }
    catch (SignatureException e)        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

}