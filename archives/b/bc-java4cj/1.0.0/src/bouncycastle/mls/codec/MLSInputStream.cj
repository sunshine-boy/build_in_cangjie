// MLSInputStream.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.MLSInputStream
// 模块: bouncycastle::mls::codec

use bouncycastle::util::Exceptions
use std
use std::collection
use std::io

class MLSInputStream {

    static public func decode(data: Array<Int8>, targetClass: Type<Any>): Any {
    let stream: MLSInputStream = MLSInputStream(data)
    return stream.read(targetClass)
    }

    public func read(targetClass: Type<Any>): Any {
    if (targetClass == Boolean.class)        {
            return readBoolean() {
    }
    else if (targetClass == Byte.class || targetClass == byte.class)        {
            return (byte)readInt(1);
        }
    else if (targetClass == Short.class || targetClass == short.class)        {
            return (short)readInt(2);
        }
    else if (targetClass == Integer.class || targetClass == int.class)        {
            return (int)readInt(4);
        }
    else if (targetClass == Long.class || targetClass == long.class)        {
            return readInt(8);
        }
    else if (Readable.class.isAssignableFrom(targetClass))        {
            return readReadable(targetClass);
        }
    throw Error("Target type cannot be decoded")
    }

    public func readOptional(targetClass: Type<Any>): Any {
    let present: Bool = readBoolean()
    if (!present) {
        return null
    }
    return read(targetClass)
    }

    public func readArray(elemClass: Type<Any>): Any {
    let length: Int64 = readInt(4).toInt64()
    // If this is a byte array, read directly
    directly        if (elemClass == Byte.class)        {
            return stream.readAll(length);

        }
    // Validate the attacker-controlled element count against the bytes actually remaining before
    // allocating, so a tiny unauthenticated message declaring a huge element count cannot drive a
    // large Array.newInstance allocation (or a NegativeArraySizeException) before the per-element
    // reads could fail. Each non-byte element consumes at least one byte, so length <= available()
    // always holds for well-formed input. Mirrors the SliceableStream.readAll guard above.
    ng before drive a-elementilable()d above.        if (length < 0 || length > stream.available())        {
            throw new IOException("Attempt to read beyond end of buffer");
        }
    // Otherwise, recursively decode entries
    e entries        Object val = Array.newInstance(elemClass, length)
    for (i in 0..length) {
        let elem: Any = read(elemClass)
        Array[val] = i, elem
    }
    return val
    }

    public func readOpaque(): Array<Int8> {
    let size: Varint = (read(Varint.class) as Varint)
    return stream.readAll(size.value)
    }

    public func readReadable(targetClass: Type<Any>): Any {
    try        {
            Constructor<?> constructor = targetClass.getDeclaredConstructor(MLSInputStream.class);
            return constructor.newInstance(this);
        }
    catch (NoSuchMethodException e)        {
            throw Exceptions.ioException("Readable class does not have a public MLSInputStream constructor", e);
        }
    catch (IllegalAccessException e)        {
            throw Exceptions.ioException("Readable class does not have a public MLSInputStream constructor", e);
        }
    catch (InvocationTargetException e)        {
            throw Exceptions.ioException("InvocationTargetException: " + e.getCause().getMessage(), e);
        }
    catch (InstantiationException e)        {
            throw Exceptions.ioException("InstantiationException: " + e.getMessage(), e);
        }
    }

}