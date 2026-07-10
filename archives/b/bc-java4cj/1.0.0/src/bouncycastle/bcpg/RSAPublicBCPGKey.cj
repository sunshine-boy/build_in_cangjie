// RSAPublicBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.RSAPublicBCPGKey
// 模块: bouncycastle::bcpg

use std::io
use std::math

class for {

    public func getPublicExponent(): BigInt {
    return e.getValue()
    }

    public func getModulus(): BigInt {
    return n.getValue()
    }

    public func getFormat(): String {
    return "PGP"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return super.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func encode(out: BCPGOutputStream) {
    out.writeObject(n)
    out.writeObject(e)
    }

}