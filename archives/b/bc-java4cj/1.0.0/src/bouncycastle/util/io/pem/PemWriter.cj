// PemWriter.cj — 自动翻译
// 源: org.bouncycastle.util.io.pem.PemWriter
// 模块: bouncycastle::util::io::pem

use bouncycastle::util::Strings
use bouncycastle::util::encoders::Base64
use std::collection
use std::io

class PemWriter {

    public func getOutputSize(obj: PemObject): Int64 {
    // BEGIN and END boundaries.
    ndaries.        int size = (2 * (obj.getType().length() + 10 + nlLength)) + 6 + 4
    if (!obj.getHeaders().isEmpty())        {
            for (Iterator it = obj.getHeaders().iterator(); it.hasNext();)
            {
                PemHeader hdr = (PemHeader)it.next();

                size += hdr.name.fileSize + ": ".length() + hdr.getValue().length() {
        + nlLength;
            }

            size += nlLength
    }
    // base64 encoding
    encoding        int dataLen = ((obj.getContent().length + 2) / 3) * 4
    size += dataLen + (((dataLen + LINE_LENGTH - 1) / LINE_LENGTH) * nlLength)
    return size
    }

    public func writeObject(objGen: PemObjectGenerator) {
    let obj: PemObject = objGen.generate()
    writePreEncapsulationBoundary(obj.getType())
    if (!obj.getHeaders().isEmpty())        {
            for (Iterator it = obj.getHeaders().iterator(); it.hasNext();)
            {
                PemHeader hdr = (PemHeader)it.next();

                // A CR or LF in a header name or value would inject extra header lines, or a blank
                // line would terminate the header block early -- a PEM header injection. Reject it.
                if (hasLineBreak(hdr.name) || hasLineBreak(hdr.getValue()))
                {
                    throw new IllegalArgumentException("PEM header must not contain CR/LF");
                }

                this.write(hdr.name);
                this.write(": ");
                this.write(hdr.getValue());
                this.newLine();
            }

            this.newLine() {
    }
    writeEncoded(obj.getContent())
    writePostEncapsulationBoundary(obj.getType())
    }

    public func writeEncoded(bytes: Array<Int8>) {
    bytes = Base64.encode(bytes)
    for (i in 0..bytes.size) {
        let index: Int64 = 0
        while (index != buf.size)            {
                if ((i + index) >= bytes.size)
                {
                    break;
                }
                buf[index] = (char) {
            bytes[i + index]
            index++
        }
        this.write(buf, 0, index)
        this.newLine()
    }
    }

    public func writePreEncapsulationBoundary(type: String) {
    this.write("-----BEGIN " + type + "-----")
    this.newLine()
    }

    public func writePostEncapsulationBoundary(type: String) {
    this.write("-----END " + type + "-----")
    this.newLine()
    }

    static public func hasLineBreak(s: String): Bool {
    return s != null && (s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0)
    }

}