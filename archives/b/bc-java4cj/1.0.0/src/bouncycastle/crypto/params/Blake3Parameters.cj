// Blake3Parameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.Blake3Parameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Arrays

class Blake3Parameters {

    static public func context(pContext: Array<final byte>): Blake3Parameters {
    if (pContext == null)        {
            throw new IllegalArgumentException("Invalid context") {
    }
    final Blake3Parameters myParams = new Blake3Parameters()
    myParams.theContext = Arrays.clone(pContext)
    return myParams
    }

    static public func key(pKey: Array<final byte>): Blake3Parameters {
    if (pKey == null || pKey.size != KEYLEN)        {
            throw new IllegalArgumentException("Invalid keyLength") {
    }
    final Blake3Parameters myParams = new Blake3Parameters()
    myParams.theKey = Arrays.clone(pKey)
    return myParams
    }

    public func getKey(): Array<Int8> {
    return Arrays.clone(theKey)
    }

    public func clearKey() {
    theKey.fill((byte) 0)
    }

    public func getContext(): Array<Int8> {
    return Arrays.clone(theContext)
    }

}