// X9IntegerConverter.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9IntegerConverter
// 模块: bouncycastle::asn1::x9

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use std::math

class which {

    public func getByteLength(c: ECCurve): Int64 {
    return c.getFieldElementEncodingLength()
    }

    public func integerToBytes(s: BigInt, qLength: Int64): Array<Int8> {
    let bytes: Array<Int8> = s.toByteArray()
    if (qLength < bytes.size)        {
            byte[] tmp = new byte[qLength];
        
            System.arraycopy(bytes, bytes.size - tmp.size, tmp, 0, tmp.size) {
        ;
            
            return tmp
    }
    else if (qLength > bytes.size)        {
            byte[] tmp = new byte[qLength];
        
            Array::copyOf(bytes,  bytes.size);
            
            return tmp; 
        }
    return bytes
    }

}