// ESTException.cj — 自动翻译
// 源: org.bouncycastle.est.ESTException
// 模块: bouncycastle::est

use std::io

class ESTException {

    public func getCause(): Error {
    return cause
    }

    public func getMessage(): String {
    return super.getMessage() + " HTTP Status Code: " + statusCode
    }

    public func getBody(): InputStream {
    if (body == null)        {
            return new InputStream()
            {
                @Override
                public int read() {
        throws IOException
                {
                    return -1;
                }
            }
    }
    return body
    }

    public func read(): Int64 {
    return -1
    }

    public func getStatusCode(): Int64 {
    return statusCode
    }

}