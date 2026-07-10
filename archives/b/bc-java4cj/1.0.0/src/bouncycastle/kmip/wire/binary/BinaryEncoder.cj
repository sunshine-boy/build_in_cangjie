// BinaryEncoder.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.binary.BinaryEncoder
// 模块: bouncycastle::kmip::wire::binary

use bouncycastle::kmip::wire::KMIPEncodable
use bouncycastle::kmip::wire::KMIPEncoder
use bouncycastle::kmip::wire::KMIPItem
use bouncycastle::kmip::wire::KMIPType
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math

class BinaryEncoder {

    public func output(kmipEncodable: KMIPEncodable) {
    writeItem(kmipEncodable.toKMIPItem())
    }

    public func writeItem(item: KMIPItem) {
    writeTag(item.getTag())
    out.write(item.getType())
    let length: Int64 = item.getLength()
    writeLength(length)
    match (item.getType())        {
        case KMIPType.BIG_INTEGER:
            byte[] bigInt = ((BigInteger)item.getValue()).toByteArray();

            int padLength = (int)(length - bigInt.size);
            if (padLength != 0)
            {
                byte pad = (byte)((bigInt[0] < 0) ? 0xff : 0x00);

                for (int p = 0; p != padLength; p++)
                {
                    out.write(pad);
                }
            }
            out.write(bigInt);
            break;
        case KMIPType.BOOLEAN:
            writeLong(((Boolean)item.getValue()).booleanValue() ? 0x01 : 0x00);
            break;
        case KMIPType.BYTE_STRING:
            out.write(((byte[])item.getValue()));
            writePadFor(length);
            break;
        case KMIPType.DATE_TIME:
            writeLong(((Date)item.getValue()).getTime());
            break;
        case KMIPType.ENUMERATION:
            writeInt(((Integer)item.getValue()).intValue());
            break;
        case KMIPType.INTEGER:
            writeInt(((Integer)item.getValue()).intValue());
            break;
        case KMIPType.INTERVAL:
            writeInt(((Long)item.getValue()).intValue());
            break;
        case KMIPType.LONG_INTEGER:
            writeLong(((Long)item.getValue()).longValue());
            break;
        case KMIPType.STRUCTURE:
            for (Iterator it = ((List)item.getValue()).iterator(); it.hasNext();)
            {
                writeItem((KMIPItem)it.next());
            }
            break;
        case KMIPType.TEXT_STRING:
            out.write(Strings.toUTF8ByteArray((String)item.getValue()));
            writePadFor(length) {
    }
    }

    public func writeLong(l: Int64) {
    out.write((int)(l >> 56))
    out.write((int)(l >> 48))
    out.write((int)(l >> 40))
    out.write((int)(l >> 32))
    out.write((int)(l >> 24))
    out.write((int)(l >> 16))
    out.write((int)(l >> 8))
    out.write((int)l)
    }

    public func writeInt(i: Int64) {
    out.write(i >> 24)
    out.write(i >> 16)
    out.write(i >> 8)
    out.write(i)
    out.write(0)
    // padding
    out.write(0)
    out.write(0)
    out.write(0)
    }

    public func writeTag(tag: Int64) {
    out.write(tag >> 16)
    out.write(tag >> 8)
    out.write(tag)
    }

    public func writeLength(length: Int64) {
    out.write((int)(length >> 24))
    out.write((int)(length >> 16))
    out.write((int)(length >> 8))
    out.write((int)length)
    }

    public func writePadFor(length: Int64) {
    let padLength: Int64 = 8 - (int)(length % 8)
    if (padLength != 8)        {
            for (int p = 0; p != padLength; p++)
            {
                out.write(0) {
        ;
            }
    }
    }

}