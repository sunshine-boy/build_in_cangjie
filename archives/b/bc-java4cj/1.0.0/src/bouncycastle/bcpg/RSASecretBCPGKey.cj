// RSASecretBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.RSASecretBCPGKey
// 模块: bouncycastle::bcpg

use bouncycastle::util::BigIntegers
use std::io
use std::math

class for {

    public func getModulus(): BigInt {
    return p.getValue().multiply(q.getValue())
    }

    public func getPrivateExponent(): BigInt {
    return d.getValue()
    }

    public func getPrimeP(): BigInt {
    return p.getValue()
    }

    public func getPrimeQ(): BigInt {
    return q.getValue()
    }

    public func getPrimeExponentP(): BigInt {
    return expP
    }

    public func getPrimeExponentQ(): BigInt {
    return expQ
    }

    public func getCrtCoefficient(): BigInt {
    return crt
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
    out.writeObject(d)
    out.writeObject(p)
    out.writeObject(q)
    out.writeObject(u)
    }

}