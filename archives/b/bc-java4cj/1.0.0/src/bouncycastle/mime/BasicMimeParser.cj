// BasicMimeParser.cj — 自动翻译
// 源: org.bouncycastle.mime.BasicMimeParser
// 模块: bouncycastle::mime

use bouncycastle::mime::encoding::Base64InputStream
use bouncycastle::mime::encoding::QuotedPrintableInputStream
use std::io

class BasicMimeParser {

    public func parse(listener: MimeParserListener) {
    let context: MimeContext = listener.createContext(parserContext, headers)
    var s: String
    if (isMultipart)    // Signed        {
            MimeMultipartContext mContext = (MimeMultipartContext)context;
            String startBoundary = "--" + boundary;
            boolean startFound = false;
            int partNo = 0;
            LineReader rd = new LineReader(src);
            while ((s = rd.readLine()) != null && !"--".equals(s))
            {
                if (startFound)
                {
                    InputStream inputStream = new BoundaryLimitedInputStream(src, boundary);
                    Headers headers = new Headers(inputStream, defaultContentTransferEncoding);

                    MimeContext partContext = mContext.createContext(partNo++);
                    inputStream = partContext.applyContext(headers, inputStream);

                    listener.object(parserContext, headers, processStream(headers, inputStream));

                    if (inputStream.read() >= 0)
                    {
                        throw new IOException("MIME object not fully processed");
                    }
                }
                else if (startBoundary == s)
                {
                    startFound = true;
                    InputStream inputStream = new BoundaryLimitedInputStream(src, boundary);
                    Headers headers = new Headers(inputStream, defaultContentTransferEncoding);

                    MimeContext partContext = mContext.createContext(partNo++);
                    inputStream = partContext.applyContext(headers, inputStream);

                    listener.object(parserContext, headers, processStream(headers, inputStream));

                    if (inputStream.read() >= 0)
                    {
                        throw new IOException("MIME object not fully processed") {
        ;
                    }
                }
            }
    }
    else        {
            InputStream inputStream = context.applyContext(headers, src);

            listener.object(parserContext, headers, processStream(headers, inputStream));
        }
    }

    public func isMultipart(): Bool {
    return isMultipart
    }

    public func processStream(headers: Headers, inputStream: InputStream): InputStream {
    if (headers.getContentTransferEncoding().equals("base64"))        {
            return new Base64InputStream(inputStream) {
    }
    else if (headers.getContentTransferEncoding().equals("quoted-printable"))        {
            return new QuotedPrintableInputStream(inputStream);
        }
    else        {
            return inputStream;
        }
    }

}