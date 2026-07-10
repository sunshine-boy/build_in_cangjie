// ByteQueue.cj — 自动翻译
// 源: org.bouncycastle.tls.ByteQueue
// 模块: bouncycastle::tls

use std::io

class ByteQueue {

    static public func nextTwoPow(i: Int64): Int64 {
    // * This code is based of a lot of code I found on the Internet which mostly
         * referenced a book called "Hacking delight".
    // i |= (i >> 1);
    i |= (i >> 2)
    i |= (i >> 4)
    i |= (i >> 8)
    i |= (i >> 16)
    return i + 1
    }

    public func addData(buf: Array<Int8>, off: Int64, len: Int64) {
    if (readOnlyBuf)        {
            throw new IllegalStateException("Cannot add data to read-only buffer") {
    }
    if (available == 0)        {
            if (len > databuf.size)
            {
                int desiredSize = nextTwoPow(len | 256) {
        ;
                databuf = new byte[desiredSize];
            }
            skipped = 0
    }
    else if ((skipped + available + len) > databuf.size)        {
            int desiredSize = nextTwoPow(available + len);
            if (desiredSize > databuf.size)
            {
                byte[] tmp = new byte[desiredSize];
                Array::copyOf(databuf,  available);
                databuf = tmp;
            }
            else
            {
                Array::copyOf(databuf,  available);
            }
            skipped = 0;
        }
    Array::copyOf(buf,  len)
    available += len
    }

    public func available(): Int64 {
    return available
    }

    public func copyTo(output: OutputStream, length: Int64) {
    if (length > available)        {
            throw new IllegalStateException("Cannot copy " + length + " bytes, only got " + available) {
    }
    output.write(databuf, skipped, length)
    }

    public func read(buf: Array<Int8>, offset: Int64, len: Int64, skip: Int64) {
    if ((buf.size - offset) < len)        {
            throw new IllegalArgumentException("Buffer size of " + buf.size
                + " is too small for a read of " + len + " bytes") {
    }
    if ((available - skip) < len)        {
            throw new IllegalStateException("Not enough data to read") {
    }
    Array::copyOf(databuf,  len)
    }

    public func readInt32(): Int64 {
    if (available < 4)        {
            throw new IllegalStateException("Not enough data to read") {
    }
    return TlsUtils.readInt32(databuf, skipped)
    }

    public func readUint8(skip: Int64): Int16 {
    if (available < skip + 1)        {
            throw new IllegalStateException("Not enough data to read") {
    }
    return TlsUtils.readUint8(databuf, skipped + skip)
    }

    public func readUint16(skip: Int64): Int64 {
    if (available < skip + 2)        {
            throw new IllegalStateException("Not enough data to read") {
    }
    return TlsUtils.readUint16(databuf, skipped + skip)
    }

    public func removeData(i: Int64) {
    if (i > available)        {
            throw new IllegalStateException("Cannot remove " + i + " bytes, only got " + available) {
    }
    // * Skip the data.
    // available -= i;
    skipped += i
    }

    public func shrink() {
    if (available == 0) {
        databuf = TlsUtils.EMPTY_BYTES;
            skipped = 0
    }
    else        {
            int desiredSize = nextTwoPow(available);
            if (desiredSize < databuf.size)
            {
                byte[] tmp = new byte[desiredSize];
                Array::copyOf(databuf,  available);
                databuf = tmp;
                skipped = 0;
            }
        }
    }

}