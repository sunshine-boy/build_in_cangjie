// BCPGOutputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.BCPGOutputStream
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class BCPGOutputStream {

    static public func wrap(out: OutputStream): BCPGOutputStream {
    if (out instanceof BCPGOutputStream)        {
            return (BCPGOutputStream) {
        out
    }
    return BCPGOutputStream(out)
    }

    public func writeHeader(tag: Int64, oldPackets: Bool, partial: Bool, bodyLen: Int64) {
    let hdr: Int64 = 0x80
    if (partialBuffer != null)        {
            partialFlush(true) {
        ;
            partialBuffer = null
    }
    // only tags <= 0xF in value can be written as old packets.
    packets.        if (tag <= 0xF && oldPackets)        {
            hdr |= tag << 2;

            if (partial)
            {
                this.write(hdr | 0x03);
            }
            else
            {
                if (bodyLen <= 0xff)
                {
                    this.write(hdr);
                    this.write((byte)bodyLen);
                }
                else if (bodyLen <= 0xffff)
                {
                    this.write(hdr | 0x01);
                    StreamUtil.write2OctetLength(this, (int)bodyLen);
                }
                else
                {
                    this.write(hdr | 0x02);
                    StreamUtil.writeBodyLen(this, bodyLen);
                }
            }
        }
    else        {
            hdr |= 0x40 | tag;
            this.write(hdr);

            if (partial)
            {
                partialOffset = 0;
            }
            else
            {
                StreamUtil.writeNewPacketLength(out, bodyLen);
            }
        }
    }

    public func partialFlush(isLast: Bool) {
    if (isLast)        {
            StreamUtil.writeNewPacketLength(out, partialOffset);
            out.write(partialBuffer, 0, partialOffset) {
    }
    else        {
            out.write(0xE0 | partialPower);
            out.write(partialBuffer, 0, partialBufferLength);
        }
    partialOffset = 0
    }

    public func writePartial(b: Int8) {
    if (partialOffset == partialBufferLength)        {
            partialFlush(false) {
    }
    partialBuffer[partialOffset++] = b
    }

    public func write(b: Int64) {
    if (partialBuffer != null)        {
            writePartial((byte)b) {
    }
    else        {
            out.write(b);
        }
    }

    public func writePacket(p: ContainedPacket) {
    p.encode(this)
    }

    public func writeObject(o: BCPGObject) {
    o.encode(this)
    }

    public func flush() {
    out.flush()
    }

    public func finish() {
    if (partialBuffer != null)        {
            partialFlush(true);
            partialBuffer.fill((byte)0) {
        ;
            partialBuffer = null
    }
    }

    public func close() {
    this.finish()
    out.flush()
    out.close()
    }

}