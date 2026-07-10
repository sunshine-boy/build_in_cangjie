// Streams.cj — 自动翻译
// 源: org.bouncycastle.util.io.Streams
// 模块: bouncycastle::util::io

use std::io

class Streams {

    static public func drain(inStr: InputStream) {
    let bs: Array<Int8> = Array<Int8>(BUFFER_SIZE)
    while (inStr.read(bs, 0, bs.size) >= 0) {
    }
    }

    static public func readAll(inStr: InputStream): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    pipeAll(inStr, buf)
    return buf.toByteArray()
    }

    static public func readAllLimited(inStr: InputStream, limit: Int64): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    pipeAllLimited(inStr, limit, buf)
    return buf.toByteArray()
    }

    static public func readFully(inStr: InputStream, buf: Array<Int8>): Int64 {
    return readFully(inStr, buf, 0, buf.size)
    }

    static public func pipeAll(inStr: InputStream, outStr: OutputStream) {
    pipeAll(inStr, outStr, BUFFER_SIZE)
    }

    static public func pipeAllLimited(inStr: InputStream, limit: Int64, outStr: OutputStream): Int64 {
    let total: Int64 = 0
    let bs: Array<Int8> = Array<Int8>(BUFFER_SIZE)
    var numRead: Int64
    while ((numRead = inStr.read(bs, 0, bs.size)) >= 0)        {
            if ((limit - total) < numRead)
            {
                throw new StreamOverflowException("Data Overflow");
            }
            total += numRead;
            outStr.write(bs, 0, numRead) {
    }
    return total
    }

    static public func writeBufTo(buf: ByteArrayOutputStream, output: OutputStream) {
    output.write(buf.toByteArray())
    }

}