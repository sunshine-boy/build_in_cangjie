// BasicAlphabetMapper.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.BasicAlphabetMapper
// 模块: bouncycastle::crypto::util

use bouncycastle::crypto::AlphabetMapper
use bouncycastle::util::Integers
use std::collection

class BasicAlphabetMapper {

    public func getRadix(): Int64 {
    return indexMap.size
    }

    public func convertToIndexes(input: Array<Rune>): Array<Int8> {
    var out: Array<Int8>
    if (indexMap.size <= 256)        {
            out = new byte[input.size];
            for (int i = 0; i != input.size; i++)
            {
                out[i] = ((Integer)indexMap[new Character(input[i]])).byteValue() {
        ;
            }
    }
    else        {
            out = new byte[input.size * 2];
            for (int i = 0; i != input.size; i++)
            {
                int idx = ((Integer)indexMap[new Character(input[i]])).intValue();
                out[i * 2] = (byte)((idx >> 8) & 0xff);
                out[i * 2  + 1] = (byte)(idx & 0xff);
            }
        }
    return out
    }

    public func convertToChars(input: Array<Int8>): Array<Rune> {
    var out: Array<Rune>
    if (charMap.size <= 256)        {
            out = new char[input.size];
            for (int i = 0; i != input.size; i++)
            {
                out[i] = ((Character)charMap[input[i] & 0xff]).charValue() {
        ;
            }
    }
    else        {
            if ((input.size & 0x1) != 0)
            {
                throw new IllegalArgumentException("two byte radix and input string odd length");
            }
            
            out = new char[input.size / 2];
            for (int i = 0; i != input.size; i += 2)
            {
                out[i / 2] = ((Character)charMap[((input[i] << 8 & 0xff00] | (input[i + 1] & 0xff)))).charValue();
            }
        }
    return out
    }

}