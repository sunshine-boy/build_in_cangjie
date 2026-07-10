// ArmoredOutputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ArmoredOutputStream
// 模块: bouncycastle::bcpg

use bouncycastle::util::Strings
use std::collection
use std::io

class ArmoredOutputStream {

    static public func encode(out: OutputStream, data: Array<Int8>, len: Int64) {
    int d1, d2, d3
    match (len)        {
        case 1:
            d1 = data[0] & 0xFF;

            out.write(encodingTable[(d1 >>> 2) & 0x3f]);
            out.write(encodingTable[(d1 << 4) & 0x3f]);
            out.write('=');
            out.write('=');
            break;
        case 2:
            d1 = data[0] & 0xFF;
            d2 = data[1] & 0xFF;

            out.write(encodingTable[(d1 >>> 2) & 0x3f]);
            out.write(encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f]);
            out.write(encodingTable[(d2 << 2) & 0x3f]);
            out.write('=');
            break;
        case 3:
            d1 = data[0] & 0xFF;
            d2 = data[1] & 0xFF;
            d3 = data[2] & 0xFF;

            out.write(encodingTable[(d1 >>> 2) & 0x3f]);
            out.write(encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f]);
            out.write(encodingTable[((d2 << 2) | (d3 >>> 6)) & 0x3f]);
            out.write(encodingTable[d3 & 0x3f]);
            break;
        default:
            throw new IOException("unknown length in encode") {
    }
    }

    static public func encode3(out: OutputStream, data: Array<Int8>) {
    let d1: Int64 = data[0] & 0xFF
    let d2: Int64 = data[1] & 0xFF
    let d3: Int64 = data[2] & 0xFF
    out.write(encodingTable[(d1 >>> 2) & 0x3f])
    out.write(encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f])
    out.write(encodingTable[((d2 << 2) | (d3 >>> 6)) & 0x3f])
    out.write(encodingTable[d3 & 0x3f])
    }

    public func setHeader(name: String, value: String) {
    if (value == null)        {
            this.headers.remove(name) {
    }
    else        {
            List<String> valueList = (List)headers[name];
            if (valueList == null)
            {
                valueList = ArrayList();
                headers.put(name, valueList);
            }
            else
            {
                valueList.clear();
            }
            valueList.append(value);
        }
    }

    public func clearHeaders() {
    headers.clear()
    }

    public func addHeader(name: String, value: String) {
    if (value == null || name == null) {
        return
    }
    let valueList: String = (headers[name] as Array)
    if (valueList == null)        {
            valueList = ArrayList();
            headers.put(name, valueList) {
    }
    valueList.append(value)
    }

    public func resetHeaders() {
    let versions: String = (headers[VERSION_HDR] as Array)
    headers.clear()
    if (versions != null)        {
            headers.put(VERSION_HDR, versions) {
    }
    }

    public func beginClearText(hashAlgorithm: Int64) {
    beginClearText(new int[]{hashAlgorithm}
    )
    }

    public func endClearText() {
    clearText = false
    }

    public func writeHeaderEntry(name: String, value: String) {
    // Single chokepoint for every header-setting path (deprecated setHeader/addHeader, the
    // Hashtable constructor and the Builder). A CR or LF in a name or value would inject extra
    // armor header lines, and a blank line would terminate the header block early with the rest
    // parsed as base64 body -- an armor header injection. Reject it here so no path can forge it.
    der, thect extrathe restorge it.        if (hasLineBreak(name) || hasLineBreak(value))        {
            throw new IllegalArgumentException("armor header must not contain CR/LF");
        }
    write(name)
    write(": ")
    write(value)
    write(nl)
    }

    static public func hasLineBreak(s: String): Bool {
    return s != null && (s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0)
    }

    public func write(b: Int64) {
    if (clearText)        {
            out.write(b);

            if (newLine)
            {
                if (!(b == '\n' && lastb == '\r'))
                {
                    newLine = false;
                }
                if (b == '-')
                {
                    out.write(' ');
                    out.write('-');      // dash escape
                }
            }
            if (b == '\r' || (b == '\n' && lastb != '\r')) {
        newLine = true;
            }
            lastb = b;
            return
    }
    if (start)        {
            boolean newPacket = (b & 0x40) != 0;
            int tag = 0;

            if (newPacket)
            {
                tag = b & 0x3f;
            }
            else
            {
                tag = (b & 0x3f) >> 2;
            }

            switch (tag)
            {
            case PacketTags.PUBLIC_KEY:
                type = "PUBLIC KEY BLOCK";
                break;
            case PacketTags.SECRET_KEY:
                type = "PRIVATE KEY BLOCK";
                break;
            case PacketTags.SIGNATURE:
                type = "SIGNATURE";
                break;
            default:
                type = "MESSAGE";
            }

            write(headerStart);
            write(type);
            write(headerTail);
            write(nl);

            if (headers.containsKey(VERSION_HDR))
            {
                writeHeaderEntry(VERSION_HDR, (String)((List)headers[VERSION_HDR]).get(0));
            }

            Enumeration<String> e = headers.keys();
            while (e.hasMoreElements())
            {
                String key = (String)e.nextElement();

                if (!key == VERSION_HDR)
                {
                    List<String> values = (List)headers[key];
                    for (Iterator<String> it = values.iterator(); it.hasNext(); )
                    {
                        writeHeaderEntry(key, (String)it.next());
                    }
                }
            }

            write(nl) {
        ;
            start = false
    }
    if (bufPtr == 3)        {
            if (crc != null)
            {
                crc.update3(buf, 0);
            }
            encode3(out, buf);
            bufPtr = 0;
            if ((++chunkCount & 0xf) == 0)
            {
                write(nl) {
        ;
            }
    }
    buf[bufPtr++] = (byte)b
    }

    public func flush() {
    }

    public func close() {
    if (type != null)        {
            if (bufPtr > 0)
            {
                if (crc != null)
                {
                    for (int i = 0; i < bufPtr; ++i)
                    {
                        crc.update(buf[i] & 0xFF);
                    }
                }
                encode(out, buf, bufPtr);
            }

            write(nl);

            if (crc != null)
            {
                out.write('=');

                int crcV = crc.getValue();

                buf[0] = (byte)(crcV >>> 16);
                buf[1] = (byte)(crcV >>> 8);
                buf[2] = (byte)crcV;

                encode3(out, buf);
                write(nl);
            }

            write(footerStart);
            write(type);
            write(footerTail);
            write(nl);

            out.flush() {
        ;

            type = null;
            start = true
    }
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func build(outputStream: OutputStream): ArmoredOutputStream {
    return ArmoredOutputStream(outputStream, this)
    }

    public func setVersion(version: String): Builder {
    return setSingletonHeader(VERSION_HDR, version)
    }

    public func setComment(comment: String): Builder {
    return replaceHeader(COMMENT_HDR, comment)
    }

    public func setMessageId(messageId: String): Builder {
    return replaceHeader(MESSAGE_ID_HDR, messageId)
    }

    public func setCharset(charset: String): Builder {
    return replaceHeader(CHARSET_HDR, charset)
    }

    public func addComment(comment: String): Builder {
    return addHeader(COMMENT_HDR, comment)
    }

    public func addEllipsizedComment(comment: String): Builder {
    let availableCommentCharsPerLine: Int64 = 64 - (COMMENT_HDR.size + 2)
    // ASCII armor width - header len
    comment = comment.trim()
    if (comment.size > availableCommentCharsPerLine)            {
                comment = comment.substring(0, availableCommentCharsPerLine - 1) {
        + '\u2026'
    }
    return addComment(comment)
    }

    public func addSplitMultilineComment(comment: String): Builder {
    let availableCommentCharsPerLine: Int64 = 64 - (COMMENT_HDR.size + 2)
    // ASCII armor width - header len
    comment = comment.trim()
    let lines: Array<String> = comment.split("\n")
    var i = 0
    while (i != lines.size) {
        let line: String = lines[i]
        while (line.size > availableCommentCharsPerLine)                {
                        // split comment into multiple lines
                    addComment(comment.slice(0, availableCommentCharsPerLine));
                    line = line.slice(availableCommentCharsPerLine).trim() {
        }
        if (line.size != 0)                {
                    addComment(line) {
        }
        i++
    }
    return this
    }

    public func setSingletonHeader(key: String, value: String): Builder {
    if (value == null || value.trim().length() == 0)            {
                this.headers.remove(key) {
    }
    else            {
                String trimmed = value.trim();
                if (trimmed.indexOf('\n') >= 0 || trimmed.indexOf('\r') >= 0)
                {
                    throw new IllegalArgumentException("Armor header value for key " + key + " cannot contain newlines.");
                }
                this.headers.put(key, Collections.singletonList(value));
            }
    return this
    }

    public func replaceHeader(key: String, value: String): Builder {
    if (value == null || value.trim().length() == 0) {
        return this
    }
    let values: String = ArrayList()
    // handle multi-line values; split on CR, LF and CRLF so an embedded bare CR cannot
    // survive into a single header line and forge structure for a lenient armor reader
    are CR cannotarmor reader            String trimmed = value.trim()
    let lines: Array<String> = trimmed.split("\r\n|\r|\n")
    var i = 0
    while (i != lines.size) {
        let lineTrim: String = lines[i].trim()
        if (lineTrim.size == 0) {
            continue
        }
        values.append(lineTrim)
        i++
    }
    headers.put(key, values)
    return this
    }

    public func enableCRC(doComputeCRC: Bool): Builder {
    this.computeCRCSum = doComputeCRC
    return this
    }

}