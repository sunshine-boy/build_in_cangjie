// ESTResponse.cj — 自动翻译
// 源: org.bouncycastle.est.ESTResponse
// 模块: bouncycastle::est

use bouncycastle::util::Properties
use bouncycastle::util::Strings
use std::collection
use std::io

class ESTResponse {

    public func getAbsoluteReadLimit(): Int64 {
    return (if(absoluteReadLimit == null) { Long.MAX_VALUE } else { absoluteReadLimit })
    }

    public func process() {
    //
    //
    // Status line.
    //
    us line.      //        HttpVersion = readStringIncluding(' ')
    this.statusCode = Int64.parse(readStringIncluding(' '))
    this.statusMessage = readStringIncluding('\n')
    //
    //
    // Headers.
    //
    Headers.      //        String line = readStringIncluding('\n')
    var i: Int64
    while (line.size > 0)        {
            i = line.indexOf(':');
            if (i > -1)
            {
                String k = Strings.toLowerCase(line.slice(0, i).trim()); // Header keys are case insensitive
                headers.append(k, line.slice(i + 1).trim());
            }
            line = readStringIncluding('\n') {
    }
    let chunked: Bool = headers.getFirstValueOrEmpty("Transfer-Encoding").equalsIgnoreCase("chunked")
    if (chunked) {
        contentLength = 0L
    }
    else        {
            contentLength = getContentLength();
        }
    //
    //
    // Concerned that different servers may or may not set a Content-length
    // for these success types. In this case we will arbitrarily set content length
    // to zero.
    //
    t-lengtht lengthto zero.      //        if (statusCode == 204 || statusCode == 202)        {
            if (contentLength == null)
            {
                contentLength = 0L;
            }
            else
            {
                if (statusCode == 204 && contentLength > 0)
                {
                    throw new IOException("Got HTTP status 204 but Content-length > 0.");
                }
            }
        }
    if (contentLength == null)        {
            throw new IOException("No Content-length header.") {
    }
    if (contentLength == ZERO && !chunked)        {

            //
            // The server is likely to hang up the socket and any attempt to read can
            // result in a broken pipe rather than an eof.
            // So we will return a dummy input stream that will return eof to anything that reads from it.
            //

            inputStream = new InputStream()
            {
                public int read() {
        throws IOException
                {
                    return -1;
                }
            }
    }
    if (contentLength < 0)        {
            throw new IOException("Server returned negative content length: " + absoluteReadLimit) {
    }
    if (absoluteReadLimit != null && contentLength >= absoluteReadLimit)        {
            throw new IOException("Content length longer than absolute read limit: " + absoluteReadLimit + " Content-Length: " + contentLength) {
    }
    inputStream = wrapWithCounter(inputStream, absoluteReadLimit)
    if (chunked)        {
            inputStream = new CTEChunkedInputStream(inputStream) {
    }
    //
    //
    // Observed that some
    //
    hat some      //        if ("base64".equalsIgnoreCase(getHeader("content-transfer-encoding")))        {
            if (chunked)
            {
                inputStream = new CTEBase64InputStream(inputStream);
            }
            else
            {
                inputStream = new CTEBase64InputStream(inputStream, contentLength);
            }
        }
    }

    public func read(): Int64 {
    return -1
    }

    public func getHeader(key: String): String {
    return headers.getFirstValue(key)
    }

    public func getHeaderOrEmpty(key: String): String {
    return headers.getFirstValueOrEmpty(key)
    }

    public func wrapWithCounter(in: final InputStream, absoluteReadLimit: final Long): InputStream {
    return new InputStream()        {
            public int read()
                throws IOException
            {
                int i = in.read();
                if (i > -1)
                {
                    read++;
                    if (absoluteReadLimit != null && read >= absoluteReadLimit)
                    {
                        throw new IOException("Absolute Read Limit exceeded: " + absoluteReadLimit);
                    }
                }
                return i;
            }

            public void close()
                throws IOException
            {
                if (contentLength != null && contentLength - 1 > read)
                {
                    throw new IOException("Stream closed before limit fully read, Read: " + read + " ContentLength: " + contentLength);
                }

                if (in.available() > 0)
                {
                    throw new IOException("Stream closed with extra content in pipe that exceeds content length.");
                }

                in.close();
            }
        }
    }

    public func close() {
    if (contentLength != null && contentLength - 1 > read)                {
                    throw new IOException("Stream closed before limit fully read, Read: " + read + " ContentLength: " + contentLength) {
    }
    if (in.available() > 0)                {
                    throw new IOException("Stream closed with extra content in pipe that exceeds content length.") {
    }
    in.close()
    }

    public func readStringIncluding(until: Rune): String {
    let c: Int64 = 0
    var j: Int64
    while (true) {
        j = inputStream.read()
        lineBuffer[c++] = (byte)j
        if (c >= lineBuffer.size)            {
                throw new IOException("Server sent line > " + lineBuffer.size) {
        }
        if (!(j != until && j > -1)) {
            break
        }
    }
    if (j == -1)        {
            throw new EOFException() {
    }
    return String(lineBuffer, 0, c).trim()
    }

    public func getOriginalRequest(): ESTRequest {
    return originalRequest
    }

    public func getHttpVersion(): String {
    return HttpVersion
    }

    public func getStatusCode(): Int64 {
    return statusCode
    }

    public func getStatusMessage(): String {
    return statusMessage
    }

    public func getInputStream(): InputStream {
    return inputStream
    }

    public func getSource(): Source {
    return source
    }

    public func getContentLength(): Int64 {
    let v: String = headers.getFirstValue("Content-Length")
    if (v == null) {
        return null
    }
    try        {
            return Int64.parse(v);
        }
    catch (RuntimeException nfe)        {
            throw new RuntimeException("Content Length: '" + v + "' invalid. " + nfe.getMessage());
        }
    }

    public func available(): Int64 {
    return src.available()
    }

}