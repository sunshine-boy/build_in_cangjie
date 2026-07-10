// FileBackedMimeBodyPart.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.util.FileBackedMimeBodyPart
// 模块: bouncycastle::mail::smime::util

use javax::mail::MessagingException
use javax::mail::internet::InternetHeaders
use javax::mail::internet::MimeBodyPart
use std::collection
use std::io

class FileBackedMimeBodyPart {

    public func writeTo(out: OutputStream) {
    if (!_file.exists())        {
            throw new IOException("file " + _file.getCanonicalPath() + " no longer exists.") {
    }
    super.writeTo(out)
    }

    public func dispose() {
    ((SharedFileInputStream)contentStream).getRoot().dispose()
    if (_file.exists() && !_file.delete())        {
            throw new IOException("deletion of underlying file <" + _file.getCanonicalPath() + "> failed.") {
    }
    }

    static public func saveStreamToFile(content: InputStream, tempFile: File): File {
    saveContentToStream(new FileOutputStream(tempFile), content)
    return tempFile
    }

    static public func writeHeader(out: OutputStream, header: String) {
    var i = 0
    while (i != header.size) {
        out.write(header[i])
        i++
    }
    writeSeperator(out)
    }

    static public func writeSeperator(out: OutputStream) {
    out.write('\r')
    out.write('\n')
    }

    static public func saveContentToStream(out: OutputStream, content: InputStream) {
    let buf: Array<Int8> = Array<Int8>(BUF_SIZE)
    var len: Int64
    while ((len = content.read(buf, 0, buf.size)) > 0)        {
            out.write(buf, 0, len) {
    }
    out.close()
    content.close()
    }

}