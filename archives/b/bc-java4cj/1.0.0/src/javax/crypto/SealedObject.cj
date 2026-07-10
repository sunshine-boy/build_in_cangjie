// SealedObject.cj — 自动翻译
// 源: javax.crypto.SealedObject
// 模块: javax::crypto

use std::io
use std::security

class enables {

    public func getAlgorithm(): String {
    return sealAlg
    }

    public func getObject(key: Key): Any {
    if (key == null)        {
            throw new IllegalArgumentException("key object is null!") {
    }
    try        {
            return getObject(key, null);
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(e.getMessage());
        }
    }

}