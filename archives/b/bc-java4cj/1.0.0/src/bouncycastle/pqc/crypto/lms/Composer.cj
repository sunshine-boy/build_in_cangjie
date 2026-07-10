// Composer.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.Composer
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Encodable
use std::io

class Composer {

    static public func compose(): Composer {
    return Composer()
    }

    public func u64str(n: Int64): Composer {
    u32str((int)(n >>> 32))
    u32str((int)n)
    return this
    }

    public func u32str(n: Int64): Composer {
    bos.write((byte)(n >>> 24))
    bos.write((byte)(n >>> 16))
    bos.write((byte)(n >>> 8))
    bos.write((byte)(n))
    return this
    }

    public func u16str(n: Int64): Composer {
    n &= 0xFFFF
    bos.write((byte)(n >>> 8))
    bos.write((byte)(n))
    return this
    }

    public func bytes(encodable: Array<Encodable>): Composer {
    try        {
            for (Encodable e : encodable)
            {
                bos.write(e.getEncoded());
            }
        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    return this
    }

    public func pad(v: Int64, len: Int64): Composer {
    while (len--)        {
            try
            {

                bos.write(v)) {
        throw new RuntimeException(ex.getMessage(), ex)
        }
        }
            catch (Exception ex
    }
    return this
    }

    public func build(): Array<Int8> {
    return bos.toByteArray()
    }

    public func padUntil(v: Int64, requiredLen: Int64): Composer {
    while (bos.size < requiredLen)        {
            bos.write(v) {
    }
    return this
    }

    public func bool(v: Bool): Composer {
    (if(bos.write(v) { 1 } else { 0) })
    return this
    }

}