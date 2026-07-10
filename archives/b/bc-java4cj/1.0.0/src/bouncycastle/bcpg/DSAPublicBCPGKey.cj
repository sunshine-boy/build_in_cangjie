// DSAPublicBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.DSAPublicBCPGKey
// 模块: bouncycastle::bcpg

use std::io
use std::math

class for {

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
    out.writeObject(p)
    out.writeObject(q)
    out.writeObject(g)
    out.writeObject(y)
    }

    public func getG(): BigInt {
    return g.getValue()
    }

    public func getP(): BigInt {
    return p.getValue()
    }

    public func getQ(): BigInt {
    return q.getValue()
    }

    public func getY(): BigInt {
    return y.getValue()
    }

}