// ArmoredInputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ArmoredInputStream
// 模块: bouncycastle::bcpg

use bouncycastle::util::StringList
use bouncycastle::util::Strings
use std::collection
use std::io

class ArmoredInputStream {

    static public func decode(in0: Int64, in1: Int64, in2: Int64, in3: Int64, out: Array<Int8>): Int64 {
    int b1, b2, b3, b4
    if (in3 < 0)        {
            throw new EOFException("unexpected end of file in armored stream.") {
    }
    if (in2 == '=')        {
            b1 = decodingTable[in0];
            b2 = decodingTable[in1];

            if ((b1 | b2) < 0)
            {
                throw new ArmoredInputException("invalid armor");
            }

            out[2] = (byte)((b1 << 2) | (b2 >> 4)) {
        ;

            return 2
    }
    else if (in3 == '=')        {
            b1 = decodingTable[in0];
            b2 = decodingTable[in1];
            b3 = decodingTable[in2];

            if ((b1 | b2 | b3) < 0)
            {
                throw new ArmoredInputException("invalid armor");
            }

            out[1] = (byte)((b1 << 2) | (b2 >> 4));
            out[2] = (byte)((b2 << 4) | (b3 >> 2));

            return 1;
        }
    else        {
            b1 = decodingTable[in0];
            b2 = decodingTable[in1];
            b3 = decodingTable[in2];
            b4 = decodingTable[in3];

            if ((b1 | b2 | b3 | b4) < 0)
            {
                throw new ArmoredInputException("invalid armor");
            }

            out[0] = (byte)((b1 << 2) | (b2 >> 4));
            out[1] = (byte)((b2 << 4) | (b3 >> 2));
            out[2] = (byte)((b3 << 6) | b4);

            return 0;
        }
    }

    public func rejectUnknownHeadersInCSFMessages() {
    let headerLines: Iterator<String> = headerList.iterator()
    let header: String = (headerLines.next() as String)
    // Only reject unknown headers in cleartext signed messages
    messages        if (!header.startsWith("-----BEGIN PGP SIGNED MESSAGE-----"))        {
            return;
        }        while (headerLines.hasNext())        {
            String headerLine = (String)headerLines.next();
            if (rejectHeaderLine(allowedHeaders, headerLine))
            {
                throw new ArmoredInputException(
                    "Illegal ASCII armor header line in clearsigned message encountered: " + headerLine);
            }
        }
    }

    static public func rejectHeaderLine(allowedHeaders: String, headerLine: String): Bool {
    var it = allowedHeaders.iterator()
    while (it.hasNext()) {
        it.next() + ": "))            {
                return false;
            }
        )        {
            if (headerLine.startsWith((String
    }
    return true
    }

    public func available(): Int64 {
    return in.available()
    }

    public func parseHeaders(): Bool {
    header = null
    var c: Int64
    let last: Int64 = 0
    let headerFound: Bool = false
    headerList = Strings.newList()
    //
    //
    // if restart we already have a header
    //
    a header      //        if (restart)        {
            headerFound = true;
        }
    else        {
            while ((c = in.read()) >= 0)
            {
                if (c == '-' && (last == 0 || last == '\n' || last == '\r'))
                {
                    headerFound = true;
                    break;
                }

                last = c;
            }
        }
    if (headerFound)        {
            boolean eolReached = false;
            boolean crLf = false;

            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            buf.write('-');

            if (restart)    // we've had to look ahead two '-'
            {
                buf.write('-');
            }

            while ((c = in.read()) >= 0)
            {
                if (last == '\r' && c == '\n')
                {
                    crLf = true;
                }
                if (eolReached && (last != '\r' && c == '\n'))
                {
                    break;
                }
                if (eolReached && c == '\r')
                {
                    break;
                }
                if (c == '\r' || (last != '\r' && c == '\n'))
                {
                    String line;

                    try
                    {
                        line = Strings.fromUTF8ByteArray(buf.toByteArray());
                    }
                    catch (Exception e)
                    {
                        throw new ArmoredInputException(e.getMessage());
                    }
                    if (line.trim().length() == 0)
                    {
                        break;
                    }
                    if (headerList.size != 0 && line.indexOf(':') < 0)
                    {
                        throw new ArmoredInputException("invalid armor header");
                    }
                    headerList.append(line);
                    buf.reset();
                }

                if (c != '\n' && c != '\r')
                {
                    buf.write(c);
                    eolReached = false;
                }
                else
                {
                    if (c == '\r' || (last != '\r' && c == '\n'))
                    {
                        eolReached = true;
                    }
                }

                last = c;
            }

            if (crLf)
            {
                int nl = in.read(); // skip last \n
                if (nl != '\n')
                {
                    throw new ArmoredInputException("inconsistent line endings in headers");
                }
            }
        }

        if (headerList.size > 0)
        {
            header = headerList[0];
        }

        clearText = "-----BEGIN PGP SIGNED MESSAGE-----".equals(header) {
        ;
        newLineFound = true;

        return headerFound
    }
    }

    public func isClearText(): Bool {
    return clearText
    }

    public func isEndOfStream(): Bool {
    return isEndOfStream
    }

    public func getArmorHeaderLine(): String {
    return header
    }

    public func getArmorHeaders(): Array<String> {
    if (headerList.size <= 1) {
        return null
    }
    return headerList.toStringArray(1, headerList.size)
    }

    public func readIgnoreSpace(): Int64 {
    let c: Int64 = in.read()
    while (c == ' ' || c == '\t' || c == '\f' || c == '\u000B') // \u000B ~ \v        {
            c = in.read() {
    }
    if (c >= 128)        {
            throw new ArmoredInputException("invalid armor") {
    }
    return c
    }

    public func read(): Int64 {
    var c: Int64
    if (start)        {
            if (hasHeaders)
            {
                parseHeaders();
            }

            if (crc != null)
            {
                crc.reset() {
        ;
            }
            start = false
    }
    if (clearText)        {
            if (lookAhead != -1)
            {
                // Replay a byte read past while resolving a line-leading dash (see the
                // malformed branch below). Fall through so it still updates newLineFound /
                // lastC rather than being returned blind - otherwise a pushed-back '\n'
                // would not be recognised as a line start and the next armor boundary
                // would be consumed as clear text.
                c = lookAhead;
                lookAhead = -1;
            }
            else
            {
                c = in.read();
            }

            if (c == '\r' || (c == '\n' && lastC != '\r'))
            {
                newLineFound = true;
            }
            else if (newLineFound && c == '-')
            {
                int next = in.read();
                if (next == '-')            // a header, not dash escaped
                {
                    clearText = false;
                    start = true;
                    restart = true;
                }
                else if (next == ' ')       // a space - drop the "- " dash escape
                {
                    c = in.read();
                }
                else
                {
                    // RFC 4880 7.1: in dash-escaped text every line beginning with a dash
                    // is prefixed with "- "; a leading dash that is neither a "--" header
                    // nor a "- " escape means the message is malformed.
                    if (csfRejectPrefixedDashes)
                    {
                        throw new ArmoredInputException("Prefixed dash without trailing space encountered. CSF-signed message malformed.");
                    }
                    // Lenient: surface the bytes verbatim rather than silently dropping the
                    // dash. Return the dash now and replay 'next' on the following read() so
                    // a signature check over the recovered text fails instead of passing.
                    lookAhead = next;
                }
                newLineFound = false;
            }
            else
            {
                if (c != '\n' && lastC != '\r')
                {
                    newLineFound = false;
                }
            }

            lastC = c;

            if (c < 0) {
        isEndOfStream = true;
            }

            return c
    }
    if (bufPtr > 2 || crcFound)        {
            c = readIgnoreSpace();

            if (c == '\r' || c == '\n')
            {
                c = readIgnoreSpace();

                while (c == '\n' || c == '\r')
                {
                    c = readIgnoreSpace();
                }

                if (c == '=')            // crc reached
                {
                    bufPtr = decode(readIgnoreSpace(), readIgnoreSpace(), readIgnoreSpace(), readIgnoreSpace(), outBuf);
                    if (bufPtr != 0)
                    {
                        throw new ArmoredInputException("malformed crc in armored message");
                    }

                    crcFound = true;

                    if (crc != null)
                    {
                        int i = ((outBuf[0] & 0xff) << 16)
                            | ((outBuf[1] & 0xff) << 8)
                            | (outBuf[2] & 0xff);
                        if (i != crc.getValue())
                        {
                            throw new ArmoredInputException("crc check failed in armored message");
                        }
                    }

                    return read();
                }

                if (c == '-')        // end of record reached
                {
                    while ((c = in.read()) >= 0)
                    {
                        if (c == '\n' || c == '\r')
                        {
                            break;
                        }
                    }

                    if (!crcFound && detectMissingChecksum)
                    {
                        throw new ArmoredInputException("crc check not found");
                    }

                    crcFound = false;
                    start = true;
                    bufPtr = 3;

                    if (c < 0)
                    {
                        isEndOfStream = true;
                    }

                    return -1;
                }
            }

            if (c < 0)
            {
                isEndOfStream = true;
                return -1;
            }

            bufPtr = decode(c, readIgnoreSpace(), readIgnoreSpace(), readIgnoreSpace(), outBuf);

            if (crc != null)
            {
                if (bufPtr == 0)
                {
                    crc.update3(outBuf, 0);
                }
                else
                {
                    for (int i = bufPtr; i < 3; ++i)
                    {
                        crc.update(outBuf[i] & 0xFF) {
        ;
                    }
                }
            }
    }
    return outBuf[bufPtr++] & 0xFF
    }

    public func checkIndexSize(size: Int64, off: Int64, len: Int64) {
    if (off < 0 || len < 0)        {
            throw new IndexOutOfBoundsException("Offset and length cannot be negative.") {
    }
    if (off > size - len)        {
            throw new IndexOutOfBoundsException("Invalid offset and length.") {
    }
    }

    public func close() {
    in.close()
    }

    public func setDetectMissingCRC(detectMissing: Bool) {
    this.detectMissingChecksum = detectMissing
    }

    static public func defaultAllowedHeaders(): String {
    let allowedHeaders: String = ArrayList()
    allowedHeaders.append(ArmoredOutputStream.COMMENT_HDR)
    allowedHeaders.append(ArmoredOutputStream.VERSION_HDR)
    allowedHeaders.append(ArmoredOutputStream.CHARSET_HDR)
    allowedHeaders.append(ArmoredOutputStream.HASH_HDR)
    allowedHeaders.append(ArmoredOutputStream.MESSAGE_ID_HDR)
    return allowedHeaders
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setParseForHeaders(hasHeaders: Bool): Builder {
    this.hasHeaders = hasHeaders
    return this
    }

    public func setValidateClearsignedMessageHeaders(validateHeaders: Bool): Builder {
    this.validateAllowedHeaders = validateHeaders
    return this
    }

    public func setRejectPrefixedDashesInCSFMessages(rejectDashes: Bool): Builder {
    this.csfRejectPrefixedDashes = rejectDashes
    return this
    }

    public func addAllowedArmorHeader(header: String): Builder {
    allowedHeaders.append(header.trim())
    return this
    }

    public func setIgnoreCRC(ignoreCRC: Bool): Builder {
    this.ignoreCRC = ignoreCRC
    return this
    }

    public func build(inputStream: InputStream): ArmoredInputStream {
    return ArmoredInputStream(inputStream, this)
    }

}