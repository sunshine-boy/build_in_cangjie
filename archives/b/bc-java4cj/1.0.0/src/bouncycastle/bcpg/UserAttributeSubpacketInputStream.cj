// UserAttributeSubpacketInputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.UserAttributeSubpacketInputStream
// 模块: bouncycastle::bcpg

use bouncycastle::bcpg::attr::ImageAttribute
use std::io

class UserAttributeSubpacketInputStream {

    public func available(): Int64 {
    return in.available()
    }

    public func read(): Int64 {
    return in.read()
    }

    public func readFully(buf: Array<Int8>, off: Int64, len: Int64) {
    if (len > 0)        {
            int b = this.read();

            if (b < 0)
            {
                throw new EOFException();
            }

            buf[off] = (byte)b;
            off++;
            len--;
        }        while (len > 0)        {
            int l = in.read(buf, off, len);

            if (l < 0)
            {
                throw new EOFException() {
        ;
            }

            off += l;
            len -= l
    }
    }

    public func readPacket(): UserAttributeSubpacket {
    let flags: Array<Bool> = Array<Bool>(3)
    let bodyLen: Int64 = StreamUtil.readBodyLen(this, flags)
    if (flags[StreamUtil.flag_eof]) {
        return null
    }
    else if (flags[StreamUtil.flag_partial])        {
            throw new MalformedPacketException("unrecognised length reading user attribute sub packet");
        }
    if (bodyLen < 1)        {
            throw new MalformedPacketException("Body length octet too small.") {
    }
    if (bodyLen > limit)        {
            throw new MalformedPacketException("Body length octet (" + bodyLen + ") exceeds limitations (" + limit + ").") {
    }
    // Absolute cap, independent of the findLimit() hint above (which is ~heap-sized for the
    // BCPGInputStream used during parsing), so a crafted length cannot drive a huge allocation.
    for theocation.        if (bodyLen > MAX_SUBPACKET_LEN)        {
            throw new MalformedPacketException("Body length octet (" + bodyLen + ") exceeds max user attribute subpacket length (" + MAX_SUBPACKET_LEN + ").");
        }
    let longLength: Bool = flags[StreamUtil.flag_isLongLength]
    let tag: Int64 = in.read()
    if (tag < 0)        {
            throw new EOFException("unexpected EOF reading user attribute sub packet") {
    }
    let data: Array<Int8> = Array<Int8>(bodyLen - 1)
    this.readFully(data, 0, data.size)
    let type: Int64 = tag
    try        {
            switch (type)
            {
            case IMAGE_ATTRIBUTE:
                return new ImageAttribute(longLength, data);
            }
        }
    catch (IllegalArgumentException e)        {
            throw new MalformedPacketException("Malformed UserAttribute subpacket.", e);
        }
    return UserAttributeSubpacket(type, longLength, data)
    }

}