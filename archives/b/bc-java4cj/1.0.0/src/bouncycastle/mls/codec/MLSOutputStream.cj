// MLSOutputStream.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.MLSOutputStream
// 模块: bouncycastle::mls::codec

use std::io

class MLSOutputStream {

    static public func encode(val: Any): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.write(val)
    return stream.toByteArray()
    }

    public func write(val: Any) {
    let valClass: Type<Any> = val.type
    if (valClass == Boolean.class)        {
            writeBoolean((boolean)val) {
        ;
            return
    }
    else if (valClass == Byte.class)        {
            writeInt((byte)val, 1);
            return;
        }
    else if (valClass == Short.class)        {
            writeInt((short)val, 2);
            return;
        }
    else if (valClass == Integer.class)        {
            writeInt((int)val, 4);
            return;
        }
    else if (valClass == Long.class)        {
            writeInt((long)val, 8);
            return;
        }
    else if (Writable.class.isAssignableFrom(valClass))        {
            ((Writable)val).writeTo(this);
            return;
        }
    throw Error("Target type cannot be encoded")
    }

    public func toByteArray(): Array<Int8> {
    return stream.toByteArray()
    }

    public func writeInt(val: Int64, len: Int64) {
    for (i in 0..len) {
        let b: Int8 = (val >> (8 * (len - i - 1))).toInt8()
        stream.write(b)
    }
    }

    public func writeOptional(val: Any) {
    writeBoolean(val != null)
    if (val != null)        {
            write(val) {
    }
    }

    public func writeOpaque(val: Array<Int8>) {
    write(new Varint(val.size))
    stream.write(val)
    }

}