// OctetArrayBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.OctetArrayBCPGKey
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class OctetArrayBCPGKey {

    public func getEncoded(): Array<Int8> {
    try        {
            return super.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "PGP"
    }

    public func encode(out: BCPGOutputStream) {
    out.write(key)
    }

    public func getKey(): Array<Int8> {
    return Arrays.clone(key)
    }

}