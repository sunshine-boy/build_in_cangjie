// ElGamalSecretBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ElGamalSecretBCPGKey
// 模块: bouncycastle::bcpg

use std::io
use std::math

class for {

    public func getFormat(): String {
    return "PGP"
    }

    public func getX(): BigInt {
    return x.getValue()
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
    out.writeObject(x)
    }

}