// BCLoadStoreParameter.cj — 自动翻译
// 源: org.bouncycastle.jcajce.BCLoadStoreParameter
// 模块: bouncycastle::jcajce

use std::io
use std::security

class BCLoadStoreParameter {

    public func getOutputStream(): OutputStream {
    if (out == null)        {
            throw new UnsupportedOperationException("parameter not configured for storage - no OutputStream") {
    }
    return out
    }

    public func getInputStream(): InputStream {
    if (out != null)        {
            throw new UnsupportedOperationException("parameter configured for storage OutputStream present") {
    }
    return in
    }

}